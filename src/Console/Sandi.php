<?php

namespace Threatwatch\Console;

use Illuminate\Console\Command;
use Threatwatch\Akun;
use Threatwatch\Models\Admin;
use Threatwatch\Notifikasi;
use Threatwatch\TautanMasuk;

final class Sandi extends Command
{
  protected $signature = 'threatwatch:password';

  protected $description = 'Buat sandi dasbor baru (lupa sandi); semua yang masih masuk otomatis keluar';

  public function handle(Notifikasi $notifikasi): int
  {
    if (! $admin = Admin::first()) {
      $this->components->error('Akun dasbor belum ada. Jalankan: php artisan threatwatch:install');

      return self::FAILURE;
    }

    self::tampilkan($this, $admin->username, Akun::gantiSandi($admin));
    $notifikasi->pengaturan('Sandi dasbor diganti', 'Dibuat ulang dengan threatwatch:password. Semua yang masih masuk otomatis keluar.', 'terminal server');
    rescue(fn () => $notifikasi->kirim(), report: false);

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
