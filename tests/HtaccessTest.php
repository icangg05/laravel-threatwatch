<?php

namespace Threatwatch\Tests;

use Illuminate\Support\Facades\File;

class HtaccessTest extends TestCase
{
  private const STUB = __DIR__ . '/../stubs/htaccess.txt';

  /** Halaman 403 dari Laravel dan dari Apache harus sama. Ubah view-nya, lalu salin hasilnya ke stub sebagai satu baris. */
  public function test_halaman_penolakan_apache_sama_dengan_view(): void
  {
    app(\Threatwatch\DaftarBlokir::class)->blokir(self::TAMU, null, 'x');
    $html = preg_replace('~\n\s*~', '', $this->get('/')->assertForbidden()->getContent());

    $this->assertStringContainsString("ErrorDocument 403 \"$html\"\n", File::get(self::STUB));
    $this->assertDoesNotMatchRegularExpression('~"|%\{|\$~', $html, 'punya arti khusus di konfigurasi Apache');
    $this->assertDoesNotMatchRegularExpression('~https?://|url\((?!#|data:)|src=~', $html, 'IP yang ditolak tidak bisa memuat berkas lain');
    $this->assertLessThan(8192, max(array_map('strlen', file(self::STUB))), 'baris .htaccess yang lebih panjang membuat seluruh situs galat 500');
  }

  public function test_pemasangan_menambah_lalu_memperbarui_bloknya(): void
  {
    $folder = sys_get_temp_dir() . '/tw-publik-' . bin2hex(random_bytes(4));
    File::makeDirectory($folder);
    $this->app->usePublicPath($folder);
    $blok = trim(File::get(self::STUB));
    $pasang = function () {
      $this->artisan('threatwatch:install')->assertSuccessful()->run();

      return File::get(public_path('.htaccess'));
    };

    try {
      File::put("$folder/.htaccess", "RewriteEngine On\n# milik aplikasi\n");
      $this->assertSame($baru = "$blok\n\nRewriteEngine On\n# milik aplikasi\n", $pasang());
      $this->assertSame($baru, $pasang(), 'diulang: tidak berubah');

      File::put("$folder/.htaccess", "# atas\n# BEGIN Threatwatch\nversi lama \$1\n# END Threatwatch\n# milik aplikasi\n");
      $this->assertSame("# atas\n$blok\n# milik aplikasi\n", $pasang());
    } finally {
      File::deleteDirectory($folder);
      @unlink(config_path('threatwatch.php'));
    }
  }
}
