<?php

namespace Threatwatch;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;

/**
 * Menjalankan pemeriksaan berkas dan kesehatan sedikit demi sedikit: menumpang kunjungan setelah halamannya terkirim, dari
 * tombol di dasbor, atau dari terminal. Tidak perlu cron. Keadaannya di storage/framework/threatwatch/pemeriksaan:
 * jalan.json dan daftar.json (yang sedang berjalan), sidik.json (catatan tiap berkas), hasil.json (yang ditampilkan), dan
 * versi.json (paket bercelah dan rilis Threatwatch, yang di dasbor diperiksa sendiri-sendiri).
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

  /** Yang di dasbor punya tombol sendiri: tidak menunggu pemeriksaan berkas, dan tidak ikut diperiksa olehnya. */
  public const VERSI = ['paket', 'rilis'];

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

  /** Yang ditanyakan ke luar: situs dan halaman, serta paket dan rilis (dengan paket_waktu dan rilis_waktu). Tidak ada = belum pernah. */
  public static function luar(): array
  {
    return (self::baca('versi') ?? []) + (self::hasil()['luar'] ?? []);
  }

  /**
   * Periksa paket atau rilisnya saja, sekarang juga.
   *
   * @return bool false = sumbernya tidak bisa dihubungi; hasil yang lama, bila ada, tetap dipakai
   */
  public function versi(string $apa): bool
  {
    $isi = $apa === 'paket' ? PaketRentan::periksa() : PemeriksaKesehatan::rilis()['versi'] ?? null;
    $this->terkunci(fn () => self::catatVersi([$apa => $isi]));

    return $isi !== null;
  }

  /** Semua temuan berbahaya, termasuk yang tidak muat di hasil.json. */
  public static function jumlahBahaya(?array $h): int
  {
    return $h['jumlah_bahaya'] ?? count($h['bahaya'] ?? []); // hasil dari versi sebelum 1.5.4 belum menyimpan jumlahnya
  }

  /** Semua temuan berbahaya, juga yang tidak muat di hasil.json, untuk diunduh. @return list<array> */
  public function semuaBahaya(): array
  {
    return ($h = self::hasil()) ? $this->bahaya(self::baca('sidik') ?? ['berkas' => []], $h)[0] : [];
  }

  /** Folder untuk mengelompokkan berkas: satu paket di vendor, atau dua tingkat pertama. */
  public static function kelompok(string $berkas): string
  {
    $bagian = array_slice(explode('/', $berkas), 0, -1);

    return implode('/', array_slice($bagian, 0, ($bagian[0] ?? '') === 'vendor' ? 3 : 2)) ?: 'Folder utama';
  }

  /** Yang perlu ditangani, untuk angka di menu: tiap temuan berbahaya, satu untuk kode yang berubah, dan tiap masalah kesehatan yang berat. */
  public static function jumlah(): int
  {
    if (! $h = self::hasil()) {
      return 0;
    }

    return self::jumlahBahaya($h) + ($h['jumlah_berubah'] > 0 ? 1 : 0)
      + count(array_filter(PemeriksaKesehatan::daftar(self::luar()), fn ($k) => $k['keadaan'] === 'buruk'));
  }

  /**
   * Kerjakan satu cicilan; memulai pemeriksaan baru bila tidak ada yang sedang berjalan.
   *
   * @param  string|null  $web  folder yang dibuka pengunjung; null = yang terakhir diketahui
   * @param  bool  $versi  bila memulai yang baru: periksa juga paket dan rilisnya
   * @return array{selesai: bool, persen: ?int, kerja: string}|null null = sedang dikerjakan proses lain
   */
  public function langkah(float $detik, ?string $web = null, bool $tunggu = true, bool $versi = true): ?array
  {
    return $this->terkunci(function () use ($detik, $web, $versi) {
      $batas = microtime(true) + $detik;
      $s = $this->jalan() ?? $this->mulai($web ?? self::hasil()['web'] ?? public_path(), $versi);
      if (++$s['gagal'] > self::MAKS_GAGAL) {
        return $this->batalkan($s);
      }
      self::tulis('jalan', $s); // dicatat dulu: proses yang mati di tengah jalan terhitung gagal

      do {
        $tahap = $s['tahap'];
        $beres = match ($tahap) {
          'daftar' => $this->daftar($s, $batas),
          'berkas' => $this->berkas($s, $batas),
          default => $this->tanyaLuar($s, $tahap),
        };
        if ($beres) {
          $urutan = array_diff(array_keys(self::TAHAP), $s['versi'] ?? true ? [] : self::VERSI);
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

  /**
   * Tandai temuan aman, selama isinya tidak berubah. Bila sekaligus banyak, yang berciri webshell dilewati: yang seperti itu
   * harus dilihat satu per satu.
   *
   * @param  list<string>  $id
   * @return array{berkas: list<string>, dilewati: int}
   */
  public function aman(array $id): array
  {
    return $this->terkunci(function () use ($id) {
      $h = self::hasil();
      $temuan = collect($h['bahaya'] ?? [])->whereInStrict('id', $id)->keyBy('id');
      $gawat = $temuan->count() > 1 ? $temuan->whereIn('jenis', PemeriksaBerkas::GAWAT) : collect();
      $temuan = $temuan->diffKeys($gawat);
      if ($temuan->isNotEmpty()) {
        $sidik = self::baca('sidik');
        if ($temuan->has('halaman')) {
          $h['halaman_aman'] = self::tandaHalaman($h['luar']);
        }
        foreach (self::cariAlamat($sidik, $temuan->keys()->all()) as $alamat) {
          $c = &$sidik['berkas'][$alamat];
          $c['a'] = $c['h'];
          $c['d'] = $c['d'] === null ? null : $c['h'];
          unset($c);
        }
        $this->simpan($sidik, $h);
      }

      return ['berkas' => $temuan->pluck('berkas')->all(), 'dilewati' => $gawat->count()];
    }) ?? ['berkas' => [], 'dilewati' => 0];
  }

  /**
   * Hapus temuan. Berkasnya dipindahkan ke threatwatch/terhapus dengan akhiran .txt, sebagai bukti. Letak asalnya dicatat di
   * berkas .json di folder yang sama, supaya satu kali hapus bisa dikembalikan sekaligus.
   *
   * @param  list<string>  $id
   * @return array{berkas: list<string>, aplikasi: list<string>, terkunci: list<string>} yang dihapus; yang ditolak karena bagian aplikasinya; yang foldernya tidak bisa ditulis
   */
  public function hapus(array $id): array
  {
    return $this->terkunci(function () use ($id) {
      $h = self::hasil();
      $sidik = self::baca('sidik');
      $temuan = collect($h['bahaya'] ?? [])->whereInStrict('id', $id)->keyBy('id');
      $pemeriksa = new PemeriksaBerkas($h['web'] ?? public_path());
      $hasil = ['berkas' => [], 'aplikasi' => [], 'terkunci' => []];
      $rencana = [];
      foreach (self::cariAlamat($sidik, $temuan->keys()->all()) as $satu => $alamat) {
        if ($pemeriksa->bisaDihapus($alamat, $sidik['berkas'][$alamat])) {
          $rencana[$satu] = $alamat;
        } else {
          $hasil['aplikasi'][] = $temuan[$satu]['berkas'];
        }
      }
      if (! $rencana) {
        return $hasil;
      }

      Threatwatch::siapkan('terhapus');
      $waktu = now()->format('Ymd-His');
      $daftar = [];
      foreach ($rencana as $satu => $alamat) {
        if (file_exists($alamat)) {
          $nama = substr(preg_replace('~[^\w.-]+~', '_', str_replace('/', '__', $temuan[$satu]['berkas'])), -180);
          $daftar[$satu] = ['salinan' => "{$waktu}__{$satu}__$nama.txt", 'alamat' => $alamat, 'izin' => fileperms($alamat) & 0777, 'catatan' => $sidik['berkas'][$alamat]];
        }
      }
      // Ditulis dulu: bila prosesnya mati di tengah jalan, yang sudah dipindahkan tetap bisa dikembalikan.
      $daftar && File::put($catatan = Threatwatch::folder("terhapus/$waktu-" . bin2hex(random_bytes(3)) . '.json'), self::json($daftar));
      foreach ($rencana as $satu => $alamat) {
        if (isset($daftar[$satu])) {
          $salinan = Threatwatch::folder("terhapus/{$daftar[$satu]['salinan']}");
          if (! @rename($alamat, $salinan)) {
            $hasil['terkunci'][] = $temuan[$satu]['berkas'];
            unset($daftar[$satu]);
            continue;
          }
          @chmod($salinan, 0600);
          @touch($salinan); // umur salinannya dihitung dari sekarang
        }
        unset($sidik['berkas'][$alamat]);
        $hasil['berkas'][] = $temuan[$satu]['berkas'];
      }
      if (isset($catatan)) {
        $daftar ? File::put($catatan, self::json($daftar)) : File::delete($catatan);
      }
      $this->simpan($sidik, $h);

      return $hasil;
    }) ?? ['berkas' => [], 'aplikasi' => [], 'terkunci' => []];
  }

  /** Penghapusan terakhir yang masih bisa dikembalikan. @return array{id: string, waktu: int, jumlah: int}|null */
  public static function terakhirDihapus(): ?array
  {
    $semua = glob(Threatwatch::folder('terhapus/*.json')) ?: [];
    if (! $semua) {
      return null;
    }
    $berkas = collect($semua)->sortBy(fn ($f) => [filemtime($f), $f])->last();

    return ['id' => basename($berkas, '.json'), 'waktu' => (int) filemtime($berkas), 'jumlah' => count((array) json_decode((string) File::get($berkas), true))];
  }

  /**
   * Kembalikan satu kali hapus ke tempat semula. Yang di tempatnya sudah ada berkas lain tidak ditimpa.
   *
   * @return array{kembali: int, gagal: int}|null null = catatannya sudah tidak ada
   */
  public function pulihkan(string $id): ?array
  {
    return $this->terkunci(function () use ($id) {
      $catatan = Threatwatch::folder("terhapus/$id.json");
      if (! preg_match('~^[\w-]+$~', $id) || ! is_file($catatan)) {
        return null;
      }
      $sidik = self::baca('sidik');
      $sisa = $daftar = (array) json_decode(File::get($catatan), true);
      foreach ($daftar as $satu => $d) {
        $salinan = Threatwatch::folder("terhapus/$d[salinan]");
        if (! is_file($salinan) || file_exists($d['alamat'])) {
          continue;
        }
        File::ensureDirectoryExists(dirname($d['alamat']));
        if (@rename($salinan, $d['alamat'])) {
          @chmod($d['alamat'], $d['izin']);
          $sidik['berkas'][$d['alamat']] = $d['catatan'];
          unset($sisa[$satu]);
        }
      }
      File::delete($catatan);
      $sidik && self::hasil() && $this->simpan($sidik, self::hasil());

      return ['kembali' => count($daftar) - count($sisa), 'gagal' => count($sisa)];
    });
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
      self::catatVersi(['rilis' => PemeriksaKesehatan::rilis()['versi'] ?? null]);
      self::catatVersi(['paket' => $paket = PaketRentan::periksa()], paksa: true);
      if ($paket === null && self::hasil()) {
        @touch(self::jalur('hasil'), 1); // kunjungan berikutnya langsung memeriksa lagi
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

  private function mulai(string $web, bool $versi): array
  {
    $sidik = self::baca('sidik');
    self::tulis('daftar', []);

    return [
      'tahap' => 'daftar', 'posisi' => 0, 'banyak' => 0, 'gagal' => 0, 'mulai' => time(), 'web' => $web, 'luar' => [], 'versi' => $versi,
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

  private function tanyaLuar(array &$s, string $tahap): bool
  {
    match ($tahap) {
      'situs' => $s['luar']['situs'] = $this->kesehatan->situs(),
      'halaman' => $s['luar']['halaman'] = $this->kesehatan->halamanDepan(),
      'paket' => self::catatVersi(['paket' => PaketRentan::periksa()]),
      'rilis' => self::catatVersi(['rilis' => PemeriksaKesehatan::rilis()['versi'] ?? null]),
    };

    return true;
  }

  private function selesaikan(array $s): void
  {
    $lama = self::hasil();
    $sidik = self::baca('sidik') ?? ['versi' => '', 'berkas' => []];
    $h = ['waktu' => time(), 'lama' => time() - $s['mulai'], 'banyak' => $s['banyak'], 'web' => $s['web'], 'luar' => $s['luar'] + ($lama['luar'] ?? []), 'galat' => null]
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
    $paket = self::luar()['paket'] ?? null;
    $h['paket_dikabarkan'] = $paket ? array_column(array_filter($paket['paket'], fn ($p) => $p['tingkat'] === 3), 'nama') : ($lama['paket_dikabarkan'] ?? []);
    $baru['paket'] = array_values(array_diff($h['paket_dikabarkan'], $lama['paket_dikabarkan'] ?? []));

    usort($baru['bahaya'], fn ($a, $b) => self::kegawatan($a['jenis']) <=> self::kegawatan($b['jenis'])); // pesannya hanya memuat beberapa yang pertama
    $this->simpan($sidik, $h);
    File::delete([self::jalur('jalan'), self::jalur('daftar')]);
    Pembaru::rapikan();
    File::delete(array_filter(glob(Threatwatch::folder('terhapus/*.{txt,json}'), GLOB_BRACE) ?: [], fn ($f) => filemtime($f) < time() - self::SIMPAN_HARI * 86400));
    if ($baru['bahaya'] || $baru['berubah'] || $baru['paket']) {
      $this->notifikasi->pemeriksaan($baru['bahaya'], $baru['berubah'], $baru['paket']);
    }
  }

  private function batalkan(array $s): array
  {
    File::delete([self::jalur('jalan'), self::jalur('daftar')]);
    $lama = self::hasil() ?? ['bahaya' => [], 'jumlah_bahaya' => 0, 'berubah' => [], 'jumlah_berubah' => 0, 'banyak' => 0, 'web' => $s['web'], 'luar' => [], 'tanda' => '', 'dilewati' => []];
    self::tulis('hasil', ['waktu' => time(), 'galat' => 'Pemeriksaan terhenti di tahap "' . self::TAHAP[$s['tahap']][0] . '". Coba dari terminal: php artisan threatwatch:scan'] + $lama);

    return ['selesai' => true, 'persen' => 100, 'kerja' => 'Terhenti'];
  }

  // --- hasil

  /** Susun hasil.json dari catatan berkasnya, lalu simpan keduanya. */
  private function simpan(array $sidik, array $h): void
  {
    [$berubah, $folder] = [[], [1 => [], 2 => []]];
    $pemeriksa = new PemeriksaBerkas($h['web']);
    foreach ($sidik['berkas'] as $alamat => $c) {
      if (($c['l'] ?? 0) && $c['h'] !== '') {
        $folder[$c['l']][] = [$pemeriksa->tulis($alamat), $c['h']];
      }
      if (! self::berbahaya($c) && self::berubah($c)) {
        $berubah[] = [$pemeriksa->tulis($alamat), match (true) {
          $c['h'] === '' => 'hilang',
          $c['d'] === '' => 'baru',
          default => 'berubah',
        }, self::waktu($c)];
      }
    }
    [$bahaya, $jumlah] = $this->bahaya($sidik, $h, self::MAKS_TAMPIL);
    sort($berubah);

    self::tulis('sidik', $sidik);
    self::tulis('hasil', [
      'tanda' => bin2hex(random_bytes(8)),
      'bahaya' => $bahaya,
      'jumlah_bahaya' => $jumlah,
      'berubah' => array_slice($berubah, 0, self::MAKS_TAMPIL),
      'jumlah_berubah' => count($berubah),
      'dilewati' => $folder[1],
      'situs' => $folder[2],
    ] + $h);
    @touch(self::jalur('hasil'), $h['waktu']); // jadwal berikutnya dihitung dari pemeriksaannya, bukan dari tombol yang ditekan
  }

  /**
   * Temuan berbahaya. Yang paling gawat dan paling dekat ke folder utama lebih dulu, supaya tidak tenggelam atau terpotong $maks.
   *
   * @return array{list<array>, int} temuannya, dan jumlah sebenarnya
   */
  private function bahaya(array $sidik, array $h, ?int $maks = null): array
  {
    $bahaya = array_filter($sidik['berkas'], self::berbahaya(...));
    uksort($bahaya, fn ($a, $b) => [self::kegawatan($bahaya[$a]['t'][0]), substr_count($a, '/'), $a] <=> [self::kegawatan($bahaya[$b]['t'][0]), substr_count($b, '/'), $b]);
    $jumlah = count($bahaya);
    $bahaya = array_slice($bahaya, 0, $maks, true);
    $temuan = array_map(fn ($alamat, $c) => $this->temuan($h['web'], $alamat, $c), array_keys($bahaya), $bahaya);
    if (! empty($h['luar']['halaman']) && self::tandaHalaman($h['luar']) !== ($h['halaman_aman'] ?? null)) {
      array_unshift($temuan, self::temuanHalaman($h['luar']['halaman']));
      $jumlah++;
    }

    return [$temuan, $jumlah];
  }

  /** @return array{id: string, berkas: string, jenis: string, cuplikan: string, waktu: ?int, ukuran: int, hapus: bool} */
  private function temuan(string $web, string $alamat, array $c): array
  {
    $pemeriksa = new PemeriksaBerkas($web);

    return ['id' => self::id($alamat), 'berkas' => $pemeriksa->tulis($alamat), 'jenis' => $c['t'][0], 'cuplikan' => $c['t'][1], 'waktu' => self::waktu($c), 'ukuran' => (int) $c['s'], 'hapus' => $pemeriksa->bisaDihapus($alamat, $c)];
  }

  private static function temuanHalaman(array $h): array
  {
    return ['id' => 'halaman', 'berkas' => $h['tersembunyi'] ? 'Halaman depan (hanya terlihat oleh Google)' : 'Halaman depan', 'jenis' => 'judi', 'cuplikan' => implode(', ', $h['frasa']), 'waktu' => null, 'hapus' => false];
  }

  private static function tandaHalaman(array $luar): ?string
  {
    return empty($luar['halaman']) ? null : md5(json_encode($luar['halaman']));
  }

  /** 0 = paling gawat. */
  private static function kegawatan(string $jenis): int
  {
    return (int) array_search($jenis, array_keys(PemeriksaBerkas::LABEL), true);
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

  /** @param  list<string>  $id  @return array<string, string> id temuan => alamat berkasnya */
  private static function cariAlamat(?array $sidik, array $id): array
  {
    $dicari = array_flip($id);
    $ada = [];
    foreach ($sidik['berkas'] ?? [] as $alamat => $c) {
      isset($dicari[$satu = self::id($alamat)]) && $ada[$satu] = $alamat;
    }

    return $ada;
  }

  private static function alamat(string $baris): string
  {
    [$jenis, $alamat] = explode(':', $baris, 2);

    return $jenis === 'lain' || $jenis === 'situs' ? substr($alamat, 0, (int) strrpos($alamat, ':')) : $alamat;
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
    File::replace(self::jalur($nama), self::json($isi));
  }

  /**
   * Simpan jawaban dan waktunya. Yang tidak terjawab (null) tidak menimpa hasil yang lama, kecuali $paksa: setelah paketnya
   * diperbarui, daftar yang lama sudah tidak benar.
   */
  private static function catatVersi(array $isi, bool $paksa = false): void
  {
    $lama = self::luar();
    foreach ($isi as $apa => $jawab) {
      if ($jawab !== null || $paksa || ! isset($lama[$apa])) {
        self::tulis('versi', [$apa => $jawab, "{$apa}_waktu" => now()->getTimestamp()] + (self::baca('versi') ?? []));
      }
    }
  }

  private static function json(array $isi): string
  {
    return json_encode($isi, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
  }
}
