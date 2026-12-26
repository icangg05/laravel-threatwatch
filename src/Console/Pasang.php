<?php

namespace Threatwatch\Console;

use Illuminate\Console\Command;
use Threatwatch\Akun;
use Threatwatch\AlamatIp;
use Threatwatch\Htaccess;
use Threatwatch\Penahan;
use Threatwatch\PenahanAplikasi;
use Threatwatch\TautanMasuk;
use Threatwatch\Threatwatch;

/** Aman dijalankan berulang kali: yang sudah ada tidak diubah, kecuali blok .htaccess yang lama atau alamatnya keliru. */
final class Pasang extends Command
{
  protected $signature = 'threatwatch:install {--force : Jangan bertanya saat APP_ENV=production} {--tanpa-htaccess : Jangan menyentuh .htaccess}';

  protected $description = 'Pasang Threatwatch: config, blok .htaccess, tabel, dan akun dasbor';

  public function handle(Htaccess $htaccess): int
  {
    $this->callSilently('vendor:publish', ['--tag' => 'threatwatch-config']);
    $this->components->info('config/threatwatch.php siap.');

    $this->option('tanpa-htaccess') || $this->htaccess($htaccess);

    if ($this->call('migrate', $this->option('force') ? ['--force' => true] : []) !== self::SUCCESS) {
      $this->components->warn('Tabelnya belum dibuat. Jalankan: php artisan threatwatch:install --force');

      return self::FAILURE;
    }

    $this->login();

    $sandi = Akun::buat();
    $sandi
      ? Sandi::tampilkan($this, Akun::USERNAME, $sandi)
      : $this->line(['  Akun dasbor sudah ada. Lupa sandinya? Jalankan: php artisan threatwatch:password',
        '  Link login  : <options=bold>' . TautanMasuk::alamat() . '</>']);

    return self::SUCCESS;
  }

  private function login(): void
  {
    $login = PenahanAplikasi::telusuri();
    $belum = array_keys($login, false, true);
    $ditahan = Penahan::MAKS_SALAH . ' kali salah sandi menahan login ' . Penahan::LAMA . ' detik';

    $this->components->info(match (true) {
      config('threatwatch.tahan_login') === false => 'Penahan login Threatwatch dimatikan di config.',
      $login === [] => "Kode login tidak ditemukan. Bila aplikasinya memakai Auth::attempt(), $ditahan.",
      $belum === [] => 'Login sudah ditahan oleh aplikasinya sendiri (' . implode(', ', array_keys($login)) . '), jadi tidak ditambah.',
      default => implode(', ', $belum) . " belum menahan salah sandi. Sekarang $ditahan.",
    });
  }

  /**
   * public/.htaccess ikut git, jadi selalu diisi. Bila situsnya dibuka pengunjung dari folder lain (mis. public_html di
   * cPanel), bloknya juga dipasang di sana, dengan alamat lengkap ke folder storage aplikasi ini.
   */
  private function htaccess(Htaccess $htaccess): void
  {
    $letak = $htaccess->tanya();
    $web = $letak && $letak['apache'] ? $letak['folder'] : null;
    $publik = $web !== null && realpath($web) === realpath(public_path());

    if (! $publik) {
      $this->laporkan(public_path(), $htaccess->pasang(public_path(), null));
    }
    if ($letak === null) {
      $this->components->warn('Folder website belum bisa dipastikan, karena ' . config('app.url') . ' tidak bisa dibuka dari sini. Buka dasbor Threatwatch: bila bloknya belum tepat, ada tombol Pasang di Ringkasan.');
    }
    if ($web === null) {
      return;
    }

    $publik || $this->components->info("Folder website: $web");
    $hasil = $htaccess->pasang($web, $letak['akar']);
    $this->laporkan($web, $hasil);
    if (! in_array($hasil['hasil'], ['sama', 'ditambah', 'diperbarui'], true)) {
      return;
    }

    $terbukti = $htaccess->terbukti($letak);
    match (true) {
      $terbukti === true => $this->components->info('Sudah diuji: IP yang diblokir ditolak Apache, termasuk di halaman cache.'),
      AlamatIp::cloudflare($letak['ip']) => $this->components->warn(Htaccess::PESAN['cloudflare']),
      $terbukti === null => $this->components->warn('Bloknya terpasang, tetapi belum bisa diuji dari sini: situsnya tidak menjawab, atau IP server ini berganti-ganti setiap kali membukanya. Untuk memastikan, blokir IP ponsel Anda dari dasbor, lalu buka situsnya dari ponsel itu.'),
      default => $this->components->warn('Bloknya terpasang, tetapi Apache belum menolak IP yang diblokir. Halaman yang lewat Laravel tetap tertutup, halaman cache belum. Periksa apakah Apache boleh membaca ' . Threatwatch::folder('blokir') . '.'),
    };
  }

  /** @param  array{hasil: string, cadangan: ?string}  $hasil */
  private function laporkan(string $folder, array $hasil): void
  {
    $pesan = Htaccess::pesan("$folder/.htaccess", $hasil) . ($hasil['cadangan'] ? " Yang lama disimpan di {$hasil['cadangan']}." : '');
    in_array($hasil['hasil'], ['sama', 'ditambah', 'diperbarui'], true) ? $this->components->info($pesan) : $this->components->warn($pesan);
  }
}
