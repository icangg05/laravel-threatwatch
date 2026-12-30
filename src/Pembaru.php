<?php

namespace Threatwatch;

use Composer\Autoload\ClassLoader;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;
use ReflectionClass;

/**
 * Pembaruan paket dari dasbor. Kelas ini hanya memeriksa, menyuruh, dan membaca hasilnya; pekerjaannya dilakukan
 * stubs/pembaruan/pembaru.php di proses lain, karena folder vendor yang sedang memuat kelas ini ikut ditukar.
 */
final class Pembaru
{
  private const PAKET = 'icangg05/laravel-threatwatch';

  /** Daftar versi yang belum dipasang tidak berlaku lagi setelah sekian detik. */
  private const UMUR_RENCANA = 3600;

  /** Lama cadangan paket yang lama disimpan. */
  public const SIMPAN_HARI = 30;

  public function __construct(private Htaccess $htaccess) {}

  /** Sebab pembaruan tidak bisa dijalankan di server ini, atau null. Yang perlu proses lain diperiksa saat dijalankan. */
  public static function halangan(): ?string
  {
    $vendor = base_path('vendor');

    return match (true) {
      ! is_file(base_path('composer.json')) || ! is_file(base_path('composer.lock')) => 'composer.json atau composer.lock tidak ada di server ini. Unggah dulu keduanya.',
      realpath(dirname((string) (new ReflectionClass(ClassLoader::class))->getFileName(), 2)) !== realpath($vendor) || is_link($vendor) => 'Folder vendor tidak berada di folder proyeknya.',
      ! function_exists('proc_open') => 'Hosting ini mematikan proc_open untuk situs web.',
      ! is_writable(base_path()) || ! is_writable($vendor) || ! is_writable(base_path('composer.lock')) => 'Folder proyek atau vendor tidak bisa ditulis oleh situs ini.',
      app()->isDownForMaintenance() => 'Situs sedang ditutup dengan php artisan down.',
      default => null,
    };
  }

  /** Tentukan versinya dulu; situsnya belum disentuh. @return string|null sebab tidak dimulai */
  public function rencana(string $jenis, string $oleh): ?string
  {
    if ($jenis === 'threatwatch') {
      if (! $rilis = self::rilis()) {
        return 'Tidak ada rilis yang lebih baru untuk versi ini, atau github.com sedang tidak bisa dihubungi.';
      }

      return $this->mulai('rencana', $jenis, $oleh, ['paket' => [['nama' => self::PAKET, 'versi' => Threatwatch::VERSI, 'aman' => $rilis['versi']]], 'rilis' => $rilis]);
    }

    $periksa = Pemeriksa::luar()['paket'] ?? null;
    if (empty($periksa['paket'])) {
      return $periksa === null ? 'Daftar celahnya belum bisa diambil dari packagist.org. Coba lagi sebentar.' : 'Tidak ada paket bercelah.';
    }

    return $this->mulai('rencana', $jenis, $oleh, ['paket' => array_map(fn ($p) => array_intersect_key($p, ['nama' => 1, 'versi' => 1, 'aman' => 1]), $periksa['paket'])]);
  }

  /** Pasang yang sudah direncanakan. @return string|null sebab tidak dimulai */
  public function pasang(string $rencana, string $oleh): ?string
  {
    $kini = self::keadaan();
    if (($kini['selesai'] ?? null) !== 'siap' || $kini['id'] !== $rencana) {
      return 'Daftar versinya sudah tidak berlaku. Tekan Perbarui lagi.';
    }

    return $this->mulai('pasang', $kini['jenis'], $oleh, ['rencana' => $rencana]);
  }

  /** @return string|null sebab tidak dimulai */
  public function kembalikan(string $oleh): ?string
  {
    return self::cadangan() ? $this->mulai('kembalikan', self::cadangan()['jenis'], $oleh) : 'Cadangannya sudah tidak ada.';
  }

  /**
   * Keadaan pembaruan yang sedang atau terakhir berjalan; null = belum pernah, atau sudah ditutup. `selesai`: null (berjalan) |
   * siap (menunggu persetujuan) | baik | gagal (situsnya tidak disentuh) | kembali.
   */
  public static function keadaan(): ?array
  {
    $s = self::baca('keadaan');
    if (! $s) {
      return null;
    }
    if ($s['selesai'] === null && ! self::berjalan()) {
      $s = self::baca('keadaan') ?? $s; // bisa saja baru selesai di antara keduanya
      if ($s['selesai'] === null) {
        // Vendor sudah ditukar dan lolos diperiksa bila cadangannya ada dan pintunya sudah dibuka.
        $sudah = $s['kerja'] === 'pasang' && (self::cadangan()['id'] ?? null) === $s['id'] && ! is_file(self::folder('tukar.json'));
        $s = ['selesai' => $sudah ? 'baik' : 'gagal', 'galat' => $sudah ? null : 'Prosesnya terputus sebelum selesai. Situsnya tidak berubah.'] + $s;
      }
    }

    return $s['selesai'] === 'siap' && time() - $s['waktu'] > self::UMUR_RENCANA ? null : $s;
  }

  /** Kenapa sebuah paket tetap bercelah setelah pembaruan ini. @param  array{versi: string, aman: ?string}  $m */
  public static function sebabManual(array $m): string
  {
    return match (true) {
      $m['aman'] === null => 'belum ada versi yang memperbaikinya.',
      PaketRentan::versiBesar($m['versi'], $m['aman']) => "perlu versi $m[aman], yang beda versi besar. Naikkan bertahap di komputer Anda, sambil diuji.",
      default => "perlu versi $m[aman], yang belum diizinkan composer.json. Perbarui di komputer Anda.",
    };
  }

  /** Paket yang lama, bila masih bisa dikembalikan. */
  public static function cadangan(): ?array
  {
    $info = is_dir(self::folder('cadangan/vendor')) ? self::baca('cadangan/info') : null;

    return $info && $info['sidik'] === (string) @sha1_file(base_path('vendor/composer/installed.json')) ? $info : null;
  }

  /** Link yang mengembalikan paket yang lama walaupun Laravel tidak bisa jalan. Bukan halaman depan, karena itu bisa dijawab cache halaman. */
  public static function linkDarurat(string $token): string
  {
    return url(trim((string) config('threatwatch.alamat'), '/')) . "?threatwatch-kembalikan=$token";
  }

  /**
   * Dipanggil setelah sebuah halaman dasbor berhasil disusun dengan paket yang baru: sejak itu link daruratnya tidak
   * diperlukan lagi, karena ada tombol Kembalikan yang meminta sandi. Pintunya melepas diri di permintaan berikutnya.
   */
  public static function matikanDarurat(): void
  {
    $info = self::baca('cadangan/info');
    if (($info['darurat_sampai'] ?? 0) > time() && ! self::berjalan() && self::cadangan()) {
      File::replace(self::folder('cadangan/info.json'), json_encode(['darurat' => '', 'darurat_sampai' => 0] + $info, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR), 0600);
    }
  }

  /** Hilangkan hasil terakhir dari dasbor. Cadangannya tetap ada. */
  public static function tutup(): void
  {
    self::berjalan() || File::delete([self::folder('keadaan.json'), self::folder('rencana.json')]);
  }

  /** Hapus cadangan yang lebih lama dari SIMPAN_HARI, dan sisa proses yang terputus. */
  public static function rapikan(): void
  {
    if (! is_dir(self::folder()) || self::berjalan()) {
      return;
    }
    $buang = array_filter(glob(self::folder('{buang,uji}-*'), GLOB_BRACE | GLOB_ONLYDIR) ?: [], fn ($f) => time() - filemtime($f) > 3600);
    if ((self::keadaan()['selesai'] ?? null) !== 'siap') {
      $buang[] = self::folder('baru');
    }
    $info = self::baca('cadangan/info');
    if ($info && time() - $info['waktu'] > self::SIMPAN_HARI * 86400) {
      File::delete(self::folder('cadangan/info.json'));
      $buang[] = self::folder('cadangan');
    }
    // Selama link daruratnya berlaku, index.php sudah memuat salinan berkas ini dari folder pembaruan. Memuat keduanya membuat PHP berhenti.
    if (! function_exists('Threatwatch\Pembaruan\hapusFolder')) {
      require_once __DIR__ . '/../stubs/pembaruan/penyelamat.php';
    }
    array_map(Pembaruan\hapusFolder(...), $buang); // tautannya dilepas saja, isi yang ditujunya tetap
  }

  /** Ada kode yang ditukar pembaruan dan belum disetujui Pemeriksa? */
  public static function adaTukaran(): bool
  {
    return is_file(self::folder('terima.json'));
  }

  /** Folder dan berkas yang baru saja ditukar oleh pembaruan. Hanya dijawab sekali. @return list<string> */
  public static function barusanDitukar(): array
  {
    $isi = (array) self::baca('terima');
    File::delete(self::folder('terima.json'));

    return array_map(fn ($f) => (realpath(base_path()) ?: base_path()) . "/$f", $isi);
  }

  /** Ciri webshell di paket yang akan dipasang. @return list<string> */
  public static function periksaBaru(): array
  {
    $pemeriksa = new PemeriksaBerkas(public_path());
    $temuan = [];
    foreach (self::baca('rencana')['ubah'] ?? [] as $u) {
      $folder = self::folder("baru/vendor/$u[nama]");
      if (! is_dir($folder)) {
        continue; // paket pengembangan, tidak dipasang di server
      }
      [$tumpukan, $daftar] = [[['kode', $folder]], []];
      $pemeriksa->telusuri($tumpukan, $daftar, INF);
      foreach ($daftar as $baris) {
        [$alamat, $catatan] = $pemeriksa->periksa($baris, null, true, true) ?? [null, []];
        empty($catatan['t']) || $temuan[] = Str::after($alamat, '/baru/') . ": {$catatan['t'][1]}";
      }
    }

    return $temuan;
  }

  /** Rilis 1.x terbaru yang lebih baru dari yang terpasang. @return array{versi: string, commit: string}|null */
  private static function rilis(): ?array
  {
    $rilis = PemeriksaKesehatan::rilis();

    return $rilis && version_compare($rilis['versi'], Threatwatch::VERSI, '>') && (int) $rilis['versi'] === (int) Threatwatch::VERSI ? $rilis : null;
  }

  private function mulai(string $kerja, string $jenis, string $oleh, array $lain = []): ?string
  {
    if ($sebab = self::halangan()) {
      return $sebab;
    }
    Threatwatch::siapkan('pembaruan');
    @chmod(self::folder(), 0700);
    $f = @fopen(self::folder('kunci'), 'ce');
    if (! $f || ! flock($f, LOCK_EX | LOCK_NB)) {
      return 'Pembaruan lain sedang berjalan.';
    }
    if (! $php = self::php()) {
      return 'PHP untuk terminal tidak ditemukan di server ini, atau versinya berbeda dengan PHP situsnya.';
    }
    if (! $this->htaccess->tanya(kali: 1)) {
      $sebab = $this->htaccess->sebab();

      return 'Situs ini tidak bisa dibuka dari servernya sendiri' . ($sebab ? " ($sebab)" : '') . ', jadi hasil pembaruannya tidak bisa dipastikan. Coba lagi sebentar lagi. Bila tetap begini, periksa APP_URL di .env.';
    }

    foreach (['pembaru.php', 'penyelamat.php', 'uji.php'] as $nama) {
      File::replace(self::folder($nama), File::get(__DIR__ . "/../stubs/pembaruan/$nama"));
    }
    File::put(self::folder('.htaccess'), "Require all denied\n"); // bila seluruh proyeknya ditaruh di folder website: isinya memuat token link darurat
    File::copy(__DIR__ . '/../resources/fonts/roboto.woff2', self::folder('roboto.woff2'));
    $id = bin2hex(random_bytes(8));
    File::replace(self::folder('kerja.json'), json_encode([
      'id' => $id, 'kerja' => $kerja, 'jenis' => $jenis, 'oleh' => $oleh, 'php' => $php, 'tempat' => self::tempat(),
      'situs' => rtrim((string) config('app.url'), '/'), 'alamat' => (string) config('threatwatch.alamat'), 'sambung' => $this->htaccess->sambung(), 'zona' => (string) config('threatwatch.zona_waktu'),
    ] + $lain + ['paket' => []], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), 0600);
    flock($f, LOCK_UN);
    fclose($f);

    // Dilepas dari proses ini: situsnya tidak menunggu, dan perambannya boleh ditutup.
    $perintah = implode(' ', array_map(escapeshellarg(...), [$php, self::folder('pembaru.php'), $id]));
    $proses = @proc_open("($perintah >/dev/null 2>&1 </dev/null &)", [['file', '/dev/null', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $pipa, base_path());
    $proses && proc_close($proses);
    for ($i = 0; $i < 60; $i++) {
      if ((self::baca('keadaan')['id'] ?? null) === $id) {
        return null;
      }
      usleep(50000);
    }

    // Bila tombolnya ditekan dua kali, yang berjalan adalah permintaan yang terakhir.
    return self::berjalan() ? null : 'Prosesnya tidak bisa dijalankan dari situs web di hosting ini. Jalankan di Terminal: php artisan threatwatch:update';
  }

  /** PHP terminal yang versinya sama dengan PHP situs ini. */
  private static function php(): ?string
  {
    $versi = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
    foreach (array_unique([...(PHP_SAPI === 'cli' ? [PHP_BINARY] : []), PHP_BINDIR . '/php', PHP_BINDIR . "/php$versi"]) as $php) {
      $proses = @proc_open([$php, '-r', 'echo PHP_SAPI, PHP_MAJOR_VERSION, ".", PHP_MINOR_VERSION;'], [['file', '/dev/null', 'r'], ['pipe', 'w'], ['file', '/dev/null', 'w']], $pipa);
      if ($proses) {
        $jawab = stream_get_contents($pipa[1]);
        fclose($pipa[1]);
        proc_close($proses);
        if (str_ends_with((string) $jawab, "cli$versi")) {
          return $php;
        }
      }
    }

    return null;
  }

  private static function tempat(): array
  {
    $app = app();

    return [
      'vendor' => base_path('vendor'), 'lock' => base_path('composer.lock'), 'json' => base_path('composer.json'),
      'cache' => [
        'packages' => $app->getCachedPackagesPath(), 'services' => $app->getCachedServicesPath(), 'config' => $app->getCachedConfigPath(),
        'routes' => $app->getCachedRoutesPath(), 'events' => $app->getCachedEventsPath(),
      ],
      'tampilan' => (string) config('view.compiled'), 'pintu' => storage_path('framework/maintenance.php'),
    ];
  }

  public static function berjalan(): bool
  {
    $f = is_file(self::folder('kunci')) ? @fopen(self::folder('kunci'), 'ce') : false;
    if (! $f) {
      return false;
    }
    $bebas = flock($f, LOCK_SH | LOCK_NB);
    $bebas && flock($f, LOCK_UN);
    fclose($f);

    return ! $bebas;
  }

  private static function folder(string $isi = ''): string
  {
    return Threatwatch::folder('pembaruan' . ($isi === '' ? '' : "/$isi"));
  }

  private static function baca(string $nama): ?array
  {
    $isi = is_file(self::folder("$nama.json")) ? json_decode((string) @file_get_contents(self::folder("$nama.json")), true) : null;

    return is_array($isi) ? $isi : null;
  }
}
