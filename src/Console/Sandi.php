<?php

namespace Threatwatch\Console;

use Illuminate\Console\Command;
use Threatwatch\Akun;
use Threatwatch\Models\Admin;
use Threatwatch\TautanMasuk;

final class Sandi extends Command
{
  protected $signature = 'threatwatch:password';

  protected $description = 'Buat sandi dasbor baru (lupa sandi); semua yang masih masuk otomatis keluar';

  public function handle(): int
  {
    if (! $admin = Admin::first()) {
      $this->components->error('Akun dasbor belum ada. Jalankan: php artisan threatwatch:install');

      return self::FAILURE;
    }

    self::tampilkan($this, $admin->username, Akun::gantiSandi($admin));

    return self::SUCCESS;
  }

  public static function tampilkan(Command $perintah, string $username, string $sandi): void
  {
    $perintah->newLine();
    $perintah->line("  Username    : <options=bold>$username</>");
    $perintah->line("  Kata sandi  : <options=bold>$sandi</>");
    $perintah->line('  Link login  : <options=bold>' . TautanMasuk::alamat() . '</>');
    $perintah->line('  <comment>Simpan ketiganya sekarang. Kata sandinya tidak bisa ditampilkan lagi.</comment>');
    $perintah->newLine();
  }
}
