<?php

namespace Threatwatch\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\File;
use Illuminate\Support\ServiceProvider;

final class Pasang extends Command
{
  protected $signature = 'threatwatch:install {--tanpa-migrasi : Jangan menjalankan migrate} {--tanpa-htaccess : Jangan menyentuh public/.htaccess}';

  protected $description = 'Pasang Threatwatch: config, izin dasbor, tabel, dan blok .htaccess';

  public function handle(): int
  {
    $this->callSilently('vendor:publish', ['--tag' => 'threatwatch-config']);
    $this->components->info('config/threatwatch.php siap.');

    $berkas = app_path('Providers/ThreatwatchServiceProvider.php');
    if (! is_file($berkas)) {
      File::ensureDirectoryExists(dirname($berkas));
      File::copy(__DIR__ . '/../../stubs/ThreatwatchServiceProvider.stub', $berkas);
      ServiceProvider::addProviderToBootstrapFile('App\\Providers\\ThreatwatchServiceProvider');
      $this->components->info('app/Providers/ThreatwatchServiceProvider.php dibuat. Tentukan di sana siapa yang boleh membuka dasbor.');
    }

    $this->option('tanpa-htaccess') || $this->htaccess();
    if (! $this->option('tanpa-migrasi') && $this->call('migrate') !== self::SUCCESS) {
      $this->components->warn('Tabelnya belum dibuat. Jalankan: php artisan migrate --force');

      return self::FAILURE;
    }

    $this->newLine();
    $this->components->info('Selesai. Dasbor: ' . url((string) config('threatwatch.alamat')));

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
