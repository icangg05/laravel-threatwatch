<?php

namespace Threatwatch\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\File;
use Threatwatch\Akun;
use Threatwatch\Penahan;
use Threatwatch\PenahanAplikasi;
use Threatwatch\TautanMasuk;

/** Aman dijalankan berulang kali: yang sudah ada tidak diubah, kecuali blok .htaccess dari versi lama. */
final class Pasang extends Command
{
  protected $signature = 'threatwatch:install {--force : Jangan bertanya saat APP_ENV=production} {--tanpa-htaccess : Jangan menyentuh public/.htaccess}';

  protected $description = 'Pasang Threatwatch: config, blok .htaccess, tabel, dan akun dasbor';

  public function handle(): int
  {
    $this->callSilently('vendor:publish', ['--tag' => 'threatwatch-config']);
    $this->components->info('config/threatwatch.php siap.');

    $this->option('tanpa-htaccess') || $this->htaccess();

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

  private function htaccess(): void
  {
    $berkas = public_path('.htaccess');
    if (! is_file($berkas)) {
      $this->components->warn('public/.htaccess tidak ada (bukan Apache?). IP yang diblokir tetap ditolak lewat PHP.');

      return;
    }

    $isi = File::get($berkas);
    $blok = trim(File::get(__DIR__ . '/../../stubs/htaccess.txt'));
    $lama = '~# BEGIN Threatwatch\b.*?# END Threatwatch\b~s';
    $ada = preg_match($lama, $isi, $cocok) === 1;
    if ($ada && $cocok[0] === $blok) {
      return;
    }

    File::put($berkas, $ada ? preg_replace_callback($lama, fn () => $blok, $isi, 1) : "$blok\n\n$isi");
    $this->components->info($ada ? 'Blok Threatwatch di public/.htaccess diperbarui.' : 'Blok Threatwatch ditambahkan di paling atas public/.htaccess.');
  }
}
