<?php

namespace Threatwatch\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\File;
use Threatwatch\Akun;

/** Aman dijalankan berulang kali: yang sudah ada tidak diubah. */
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

    // url(), bukan route(): cache rute lama di server belum mengenal rute dasbor.
    $this->components->info('Dasbor: ' . url((string) config('threatwatch.alamat', 'threatwatch')));
    $sandi = Akun::buat();
    $sandi
      ? Sandi::tampilkan($this, Akun::USERNAME, $sandi)
      : $this->line('  Akun dasbor sudah ada. Lupa sandinya? Jalankan: php artisan threatwatch:password');

    return self::SUCCESS;
  }

  private function htaccess(): void
  {
    $berkas = public_path('.htaccess');
    if (! is_file($berkas)) {
      $this->components->warn('public/.htaccess tidak ada (bukan Apache?). IP yang diblokir tetap ditolak lewat PHP.');

      return;
    }

    $isi = File::get($berkas);
    if (str_contains($isi, 'BEGIN Threatwatch')) {
      return;
    }

    File::put($berkas, File::get(__DIR__ . '/../../stubs/htaccess.txt') . "\n" . $isi);
    $this->components->info('Blok Threatwatch ditambahkan di paling atas public/.htaccess.');
  }
}
