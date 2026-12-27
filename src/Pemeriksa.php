<?php

namespace Threatwatch;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;

/**
 * Menjalankan pemeriksaan berkas dan kesehatan sedikit demi sedikit: menumpang kunjungan setelah halamannya terkirim, dari
 * tombol di dasbor, atau dari terminal. Tidak perlu cron. Keadaannya di storage/framework/threatwatch/pemeriksaan:
 * jalan.json dan daftar.json (yang sedang berjalan), sidik.json (catatan tiap berkas), hasil.json (yang ditampilkan).
 */
final class Pemeriksa
{
  /** Urutan pekerjaannya => [tulisan di dasbor, persen saat mulai]. null = belum bisa dihitung, karena jumlah berkasnya belum diketahui. */
  private const TAHAP = [
    'daftar' => ['Mendata berkas', null],
    'berkas' => ['Memeriksa berkas', 8],
    'situs' => ['Membuka situs dari luar', 86],
    'halaman' => ['Memeriksa halaman depan', 90],
    'paket' => ['Mencocokkan paket PHP', 94],
    'rilis' => ['Mencari versi baru', 98],
  ];

  /** Jeda antarcicilan saat menumpang kunjungan, dan lama satu cicilan (detik). */
  private const JEDA = 3;

  private const CICILAN = 1.0;

  /** Bila cicilannya terputus sekian kali berturut-turut, pemeriksaannya dihentikan sampai jadwal berikutnya. */
  private const MAKS_GAGAL = 5;

  /** Yang dimuat di hasil.json; sisanya hanya dihitung. */
  private const MAKS_TAMPIL = 1000;

  /** Lama salinan berkas yang dihapus disimpan. */
  public const SIMPAN_HARI = 30;

  public function __construct(private PemeriksaKesehatan $kesehatan, private Notifikasi $notifikasi) {}

  /** Dipanggil setelah halaman terkirim ke pengunjung (Penjaga::terminate). */
  public static function menumpang(Request $request): void
  {
    if (Pembaru::adaTukaran()) {
      app(self::class)->setujuiPembaruan();
    }
    if (! self::jatuhTempo()) {
      return;
    }

    ignore_user_abort(true);
    // Bila server ini tidak bisa melepas pengunjungnya lebih dulu, cicilannya dibuat jauh lebih pendek.
    $dilepas = function_exists('fastcgi_finish_request') || function_exists('litespeed_finish_request');
    app(self::class)->langkah($dilepas ? self::CICILAN : self::CICILAN / 4, Htaccess::letak($request)['folder'], tunggu: false);
  }

  /** Hasil pemeriksaan terakhir, atau null bila belum pernah. */
  public static function hasil(): ?array
  {
    return self::baca('hasil');
  }

  /** Yang perlu ditangani, untuk angka di menu: tiap temuan berbahaya, satu untuk kode yang berubah, dan tiap masalah kesehatan yang berat. */
  public static function jumlah(): int
  {
    if (! $h = self::hasil()) {
      return 0;
    }

    return count($h['bahaya']) + ($h['jumlah_berubah'] > 0 ? 1 : 0)
      + count(array_filter(PemeriksaKesehatan::daftar($h['luar']), fn ($k) => $k['keadaan'] === 'buruk'));
  }

  /**
   * Kerjakan satu cicilan; memulai pemeriksaan baru bila tidak ada yang sedang berjalan.
   *
   * @param  string|null  $web  folder yang dibuka pengunjung; null = yang terakhir diketahui
   * @return array{selesai: bool, persen: ?int, kerja: string}|null null = sedang dikerjakan proses lain
   */
  public function langkah(float $detik, ?string $web = null, bool $tunggu = true): ?array
  {
    return $this->terkunci(function () use ($detik, $web) {
      $batas = microtime(true) + $detik;
      $s = $this->jalan() ?? $this->mulai($web ?? self::hasil()['web'] ?? public_path());
      if (++$s['gagal'] > self::MAKS_GAGAL) {
        return $this->batalkan($s);
      }
      self::tulis('jalan', $s); // dicatat dulu: proses yang mati di tengah jalan terhitung gagal

      do {
        $tahap = $s['tahap'];
        $beres = match ($tahap) {
          'daftar' => $this->daftar($s, $batas),
          'berkas' => $this->berkas($s, $batas),
          default => $this->luar($s, $tahap),
        };
        if ($beres) {
          $urutan = array_keys(self::TAHAP);
          $s['tahap'] = $urutan[array_search($tahap, $urutan, true) + 1] ?? null;
        }
      } while ($s['tahap'] !== null && microtime(true) < $batas);

      $s['gagal'] = 0;
      if ($s['tahap'] === null) {
        $this->selesaikan($s);

        return ['selesai' => true, 'persen' => 100, 'kerja' => 'Selesai'];
      }
      self::tulis('jalan', $s);
      [$kerja, $persen] = self::TAHAP[$s['tahap']];
      $bagian = $s['tahap'] === 'berkas' && $s['banyak'] ? $s['posisi'] / $s['banyak'] : 0;

      return ['selesai' => false, 'persen' => $persen === null ? null : (int) round($persen + $bagian * (self::TAHAP['situs'][1] - $persen)), 'kerja' => $kerja];
    }, $tunggu);
  }

  /**
   * Setujui semua kode yang berubah menurut hasil terakhir. Yang disetujui isinya saat diperiksa: bila berubah lagi sesudah
   * itu, berkasnya muncul lagi. Temuan berbahaya tidak ikut disetujui.
   *
   * @param  string|null  $tanda  tanda hasil yang sedang dilihat; null = yang terakhir
   * @return int|null jumlah berkasnya, atau null bila hasilnya sudah diganti yang lebih baru
   */
  public function terima(?string $tanda = null): ?int
  {
    return $this->terkunci(function () use ($tanda) {
      $h = self::hasil();
      if (! $h || ($tanda !== null && $tanda !== $h['tanda'])) {
        return null;
      }

      $sidik = self::baca('sidik');
      $jumlah = 0;
      foreach ($sidik['berkas'] as $alamat => &$c) {
        if (self::berbahaya($c) || ! self::berubah($c)) {
          continue;
        }
        $jumlah++;
        $c['d'] = $c['h'];
        if ($c['h'] === '') {
          unset($sidik['berkas'][$alamat]);
        }
      }
      unset($c);
      $this->simpan($sidik, $h);

      return $jumlah;
    });
  }

  /** Tandai satu temuan aman, selama isinya tidak berubah. @return string|null berkasnya, atau null bila temuannya sudah tidak ada */
  public function aman(string $id): ?string
  {
    return $this->terkunci(function () use ($id) {
      $h = self::hasil();
      $temuan = collect($h['bahaya'] ?? [])->firstWhere('id', $id);
      if (! $temuan) {
        return null;
      }

      $sidik = self::baca('sidik');
      if ($id === 'halaman') {
        $h['halaman_aman'] = self::tandaHalaman($h['luar']);
      }
      foreach ($sidik['berkas'] as $alamat => &$c) {
        if (self::id($alamat) === $id) {
          $c['a'] = $c['h'];
          $c['d'] = $c['d'] === null ? null : $c['h'];
        }
      }
      unset($c);
      $this->simpan($sidik, $h);

      return $temuan['berkas'];
    });
  }

  /**
   * Hapus satu temuan. Berkasnya dipindahkan ke threatwatch/terhapus dengan akhiran .txt, sebagai bukti dan bila ternyata salah hapus.
   *
   * @return array{berkas: ?string, galat: ?string}
   */
  public function hapus(string $id): array
  {
    return $this->terkunci(function () use ($id) {
      $h = self::hasil();
      $sidik = self::baca('sidik');
      $temuan = collect($h['bahaya'] ?? [])->firstWhere('id', $id);
      $alamat = collect(array_keys($sidik['berkas'] ?? []))->first(fn ($a) => self::id($a) === $id);
      if (! $temuan || $alamat === null) {
        return ['berkas' => null, 'galat' => 'Temuan itu sudah tidak ada di hasil terakhir.'];
      }

      $pemeriksa = new PemeriksaBerkas($h['web']);
      if (! $pemeriksa->bisaDihapus($alamat, $sidik['berkas'][$alamat])) {
        return ['berkas' => null, 'galat' => "$temuan[berkas] bagian dari aplikasinya, jadi tidak dihapus. Unggah lagi berkas aslinya."];
      }
      if (file_exists($alamat)) {
        Threatwatch::siapkan('terhapus');
        $salinan = Threatwatch::folder('terhapus/' . now()->format('Ymd-His') . '__' . substr(preg_replace('~[^\w.-]+~', '_', str_replace('/', '__', $temuan['berkas'])), -180) . '.txt');
        if (! @rename($alamat, $salinan)) {
          return ['berkas' => null, 'galat' => "$temuan[berkas] tidak bisa dihapus karena izin foldernya. Hapus lewat File Manager."];
        }
        @chmod($salinan, 0600);
        @touch($salinan); // umur salinannya dihitung dari sekarang
      }

      unset($sidik['berkas'][$alamat]);
      $this->simpan($sidik, $h);

      return ['berkas' => $temuan['berkas'], 'galat' => null];
    }) ?? ['berkas' => null, 'galat' => 'Folder storage/framework/threatwatch tidak bisa ditulis.'];
  }

  /**
   * Setujui kode yang ditukar oleh pembaruan dari dasbor, dan hanya itu. Pemeriksaan yang sedang berjalan diulang dari awal,
   * karena daftarnya dibuat sebelum paketnya ditukar.
   *
   * @param  list<string>  $berkas  berkas lain yang ikut diubah pembaruan itu
   */
  public function setujuiPembaruan(array $berkas = []): void
  {
    $this->terkunci(function () use ($berkas) {
      $kode = [...Pembaru::barusanDitukar(), ...$berkas];
      $h = self::hasil();
      $sidik = self::baca('sidik');
      if (! $kode || ! $h || ! $sidik) {
        return;
      }

      $pemeriksa = new PemeriksaBerkas($h['web']);
      [$tumpukan, $daftar] = [[], []];
      foreach ($kode as $alamat) {
        is_dir($alamat) ? $tumpukan[] = ['kode', $alamat] : $daftar[] = "kode:$alamat";
      }
      $pemeriksa->telusuri($tumpukan, $daftar, INF);
      $lama = array_filter($sidik['berkas'], fn ($alamat) => Str::startsWith("$alamat/", array_map(fn ($k) => "$k/", $kode)), ARRAY_FILTER_USE_KEY);
      $sidik['berkas'] = array_diff_key($sidik['berkas'], $lama);
      foreach ($daftar as $baris) {
        if ($hasil = $pemeriksa->periksa($baris, $lama[self::alamat($baris)] ?? null, true, true)) {
          $sidik['berkas'][$hasil[0]] = $hasil[1];
        }
      }
      File::delete([self::jalur('jalan'), self::jalur('daftar')]);
      $this->simpan($sidik, $h);
    });
  }

  /** Cocokkan lagi paketnya setelah diperbarui atau dikembalikan. Bila belum bisa, daftar yang lama tetap dibuang: isinya sudah tidak benar. */
  public function perbaruiPaket(): void
  {
    $this->terkunci(function () {
      if ($h = self::hasil()) {
        $h['luar']['paket'] = PaketRentan::periksa();
        $h['luar']['rilis'] = PemeriksaKesehatan::rilis()['versi'] ?? $h['luar']['rilis'] ?? null;
        self::tulis('hasil', $h);
        @touch(self::jalur('hasil'), $h['luar']['paket'] === null ? 1 : $h['waktu']); // 1 = kunjungan berikutnya langsung memeriksa lagi
      }
    });
  }

  /** Buka lagi situsnya dari luar, mis. setelah folder unggahannya dikunci, supaya hasil yang tampil bukan yang lama. */
  public function perbaruiSitus(): void
  {
    $this->terkunci(function () {
      if ($h = self::hasil()) {
        $h['luar']['situs'] = $this->kesehatan->situs();
        self::tulis('hasil', $h);
        @touch(self::jalur('hasil'), $h['waktu']);
      }
    });
  }

  // --- tahap

  private function mulai(string $web): array
  {
    $sidik = self::baca('sidik');
    self::tulis('daftar', []);

    return [
      'tahap' => 'daftar', 'posisi' => 0, 'banyak' => 0, 'gagal' => 0, 'mulai' => time(), 'web' => $web, 'luar' => [],
      'tumpukan' => (new PemeriksaBerkas($web))->akar(),
      // Di komputer lokal kodenya memang berubah terus, jadi yang ada sekarang selalu dianggap sah.
      'sah' => $sidik === null || app()->environment('local'),
      'ulang' => ($sidik['versi'] ?? null) !== PemeriksaBerkas::versi(),
    ];
  }

  private function daftar(array &$s, float $batas): bool
  {
    $daftar = (array) self::baca('daftar');
    $beres = (new PemeriksaBerkas($s['web']))->telusuri($s['tumpukan'], $daftar, $batas);
    self::tulis('daftar', $daftar);
    $s['banyak'] = count($daftar);

    return $beres;
  }

  private function berkas(array &$s, float $batas): bool
  {
    $pemeriksa = new PemeriksaBerkas($s['web']);
    $daftar = (array) self::baca('daftar');
    $sidik = self::baca('sidik') ?? ['versi' => '', 'berkas' => []];

    do {
      if (! $baris = $daftar[$s['posisi']] ?? null) {
        break;
      }
      $s['posisi']++;
      if ($hasil = $pemeriksa->periksa($baris, $sidik['berkas'][self::alamat($baris)] ?? null, $s['ulang'], $s['sah'])) {
        $sidik['berkas'][$hasil[0]] = $hasil[1];
      }
    } while (microtime(true) < $batas);

    $beres = $s['posisi'] >= count($daftar);
    if ($beres) {
      $ada = array_flip(array_map(self::alamat(...), $daftar));
      foreach ($sidik['berkas'] as $alamat => $c) {
        if (isset($ada[$alamat]) && (($c['l'] ?? 0) || file_exists($alamat))) {
          continue;
        }
        if (! $s['sah'] && ($c['d'] ?? '') !== '') { // kode yang disetujui, sekarang hilang
          $sidik['berkas'][$alamat] = ['h' => '', 't' => null] + $c;
        } else {
          unset($sidik['berkas'][$alamat]);
        }
      }
      $sidik['versi'] = PemeriksaBerkas::versi();
    }
    self::tulis('sidik', $sidik);

    return $beres;
  }

  private function luar(array &$s, string $tahap): bool
  {
    $s['luar'][$tahap] = match ($tahap) {
      'situs' => $this->kesehatan->situs(),
      'halaman' => $this->kesehatan->halamanDepan(),
      'paket' => PaketRentan::periksa(),
      'rilis' => PemeriksaKesehatan::rilis()['versi'] ?? null,
    };

    return true;
  }

  private function selesaikan(array $s): void
  {
    $lama = self::hasil();
    $sidik = self::baca('sidik') ?? ['versi' => '', 'berkas' => []];
    $h = ['waktu' => time(), 'lama' => time() - $s['mulai'], 'banyak' => $s['banyak'], 'web' => $s['web'], 'luar' => $s['luar'], 'galat' => null]
      + array_intersect_key($lama ?? [], ['halaman_aman' => 1]);

    // Sekali per temuan: k menyimpan sidik jari yang sudah dikabarkan.
    $baru = ['bahaya' => [], 'berubah' => 0];
    foreach ($sidik['berkas'] as $alamat => &$c) {
      $kini = $c['h'] ?: '-';
      if (($c['k'] ?? null) === $kini || ! (self::berbahaya($c) || self::berubah($c))) {
        continue;
      }
      $c['k'] = $kini;
      self::berbahaya($c) ? $baru['bahaya'][] = $this->temuan($s['web'], $alamat, $c) : $baru['berubah']++;
    }
    unset($c);
    $halaman = self::tandaHalaman($s['luar']);
    if ($halaman !== null && $halaman !== ($h['halaman_aman'] ?? null) && $halaman !== self::tandaHalaman($lama['luar'] ?? [])) {
      $baru['bahaya'][] = self::temuanHalaman($s['luar']['halaman']);
    }
    $tinggi = fn (?array $luar) => array_column(array_filter($luar['paket']['paket'] ?? [], fn ($p) => $p['tingkat'] === 3), 'nama');
    $h['paket_dikabarkan'] = isset($s['luar']['paket']) ? $tinggi($s['luar']) : ($lama['paket_dikabarkan'] ?? []);
    $baru['paket'] = array_values(array_diff($h['paket_dikabarkan'], $lama['paket_dikabarkan'] ?? []));

    $this->simpan($sidik, $h);
    File::delete([self::jalur('jalan'), self::jalur('daftar')]);
    Pembaru::rapikan();
    File::delete(array_filter(glob(Threatwatch::folder('terhapus/*.txt')) ?: [], fn ($f) => filemtime($f) < time() - self::SIMPAN_HARI * 86400));
    if ($baru['bahaya'] || $baru['berubah'] || $baru['paket']) {
      $this->notifikasi->pemeriksaan($baru['bahaya'], $baru['berubah'], $baru['paket']);
    }
  }

  private function batalkan(array $s): array
  {
    File::delete([self::jalur('jalan'), self::jalur('daftar')]);
    $lama = self::hasil() ?? ['bahaya' => [], 'berubah' => [], 'jumlah_berubah' => 0, 'banyak' => 0, 'web' => $s['web'], 'luar' => [], 'tanda' => '', 'dilewati' => []];
    self::tulis('hasil', ['waktu' => time(), 'galat' => 'Pemeriksaan terhenti di tahap "' . self::TAHAP[$s['tahap']][0] . '". Coba dari terminal: php artisan threatwatch:scan'] + $lama);

    return ['selesai' => true, 'persen' => 100, 'kerja' => 'Terhenti'];
  }

  // --- hasil

  /** Susun hasil.json dari catatan berkasnya, lalu simpan keduanya. */
  private function simpan(array $sidik, array $h): void
  {
    [$bahaya, $berubah, $dilewati] = [[], [], []];
    $pemeriksa = new PemeriksaBerkas($h['web']);
    foreach ($sidik['berkas'] as $alamat => $c) {
      if ($c['l'] ?? 0) {
        $c['h'] === '' || $dilewati[] = [$pemeriksa->tulis($alamat), $c['h']];
      }
      if (self::berbahaya($c)) {
        $bahaya[] = $this->temuan($h['web'], $alamat, $c);
      } elseif (self::berubah($c)) {
        $berubah[] = [$pemeriksa->tulis($alamat), match (true) {
          $c['h'] === '' => 'hilang',
          $c['d'] === '' => 'baru',
          default => 'berubah',
        }, self::waktu($c)];
      }
    }
    if (! empty($h['luar']['halaman']) && self::tandaHalaman($h['luar']) !== ($h['halaman_aman'] ?? null)) {
      array_unshift($bahaya, self::temuanHalaman($h['luar']['halaman']));
    }
    sort($berubah);

    self::tulis('sidik', $sidik);
    self::tulis('hasil', [
      'tanda' => bin2hex(random_bytes(8)),
      'bahaya' => array_slice($bahaya, 0, self::MAKS_TAMPIL),
      'berubah' => array_slice($berubah, 0, self::MAKS_TAMPIL),
      'jumlah_berubah' => count($berubah),
      'dilewati' => $dilewati,
    ] + $h);
    @touch(self::jalur('hasil'), $h['waktu']); // jadwal berikutnya dihitung dari pemeriksaannya, bukan dari tombol yang ditekan
  }

  /** @return array{id: string, berkas: string, jenis: string, cuplikan: string, waktu: ?int, hapus: bool} */
  private function temuan(string $web, string $alamat, array $c): array
  {
    $pemeriksa = new PemeriksaBerkas($web);

    return ['id' => self::id($alamat), 'berkas' => $pemeriksa->tulis($alamat), 'jenis' => $c['t'][0], 'cuplikan' => $c['t'][1], 'waktu' => self::waktu($c), 'hapus' => $pemeriksa->bisaDihapus($alamat, $c)];
  }

  private static function temuanHalaman(array $h): array
  {
    return ['id' => 'halaman', 'berkas' => $h['tersembunyi'] ? 'Halaman depan (hanya terlihat oleh Google)' : 'Halaman depan', 'jenis' => 'judi', 'cuplikan' => implode(', ', $h['frasa']), 'waktu' => null, 'hapus' => false];
  }

  private static function tandaHalaman(array $luar): ?string
  {
    return empty($luar['halaman']) ? null : md5(json_encode($luar['halaman']));
  }

  private static function berbahaya(array $c): bool
  {
    return ! empty($c['t']) && ($c['a'] ?? null) !== $c['h'];
  }

  private static function berubah(array $c): bool
  {
    return $c['d'] !== null && $c['d'] !== $c['h'];
  }

  /** Kapan isinya terakhir ditaruh di server ini (ctime: tidak ikut berubah bila penyusup memalsukan tanggal berkasnya). */
  private static function waktu(array $c): ?int
  {
    return $c['h'] === '' || $c['s'] === '' ? null : (int) (explode('-', $c['s'])[2] ?? 0);
  }

  private static function id(string $alamat): string
  {
    return substr(sha1($alamat), 0, 16);
  }

  private static function alamat(string $baris): string
  {
    [$jenis, $alamat] = explode(':', $baris, 2);

    return $jenis === 'lain' ? substr($alamat, 0, (int) strrpos($alamat, ':')) : $alamat;
  }

  // --- penyimpanan

  private static function jatuhTempo(): bool
  {
    $jam = (float) config('threatwatch.pemeriksaan.setiap_jam');
    if ($jam <= 0) {
      return false;
    }
    $umur = fn (string $nama) => is_file(self::jalur($nama)) ? time() - filemtime(self::jalur($nama)) : null;

    return ($umur('jalan') ?? $umur('hasil') ?? PHP_INT_MAX) >= ($umur('jalan') !== null ? self::JEDA : $jam * 3600);
  }

  /** Pemeriksaan yang sedang berjalan; yang terbengkalai lebih dari sehari diulang dari awal. */
  private function jalan(): ?array
  {
    $s = self::baca('jalan');

    return $s && time() - $s['mulai'] < 86400 ? $s : null;
  }

  private function terkunci(callable $kerja, bool $tunggu = true): mixed
  {
    Threatwatch::siapkan('pemeriksaan');
    if (! $f = @fopen(Threatwatch::folder('pemeriksaan/kunci'), 'c')) {
      return null;
    }

    try {
      return flock($f, $tunggu ? LOCK_EX : LOCK_EX | LOCK_NB) ? $kerja() : null;
    } finally {
      flock($f, LOCK_UN);
      fclose($f);
    }
  }

  private static function jalur(string $nama): string
  {
    return Threatwatch::folder("pemeriksaan/$nama.json");
  }

  private static function baca(string $nama): ?array
  {
    $isi = is_file(self::jalur($nama)) ? json_decode((string) @file_get_contents(self::jalur($nama)), true) : null;

    return is_array($isi) ? $isi : null;
  }

  private static function tulis(string $nama, array $isi): void
  {
    File::replace(self::jalur($nama), json_encode($isi, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE));
  }
}
