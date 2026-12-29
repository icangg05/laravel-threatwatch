<?php

namespace Threatwatch\Tests;

use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request as Permintaan;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;
use Illuminate\Testing\PendingCommand;
use Threatwatch\Htaccess;
use Threatwatch\Models\Kunjungan;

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

  public function test_domain_di_folder_public(): void
  {
    $folder = $this->folder('publik');
    $this->app->usePublicPath($folder);
    $this->app->useStoragePath($this->folder('storage'));
    $this->situs($folder);
    $blok = trim(File::get(self::STUB));

    File::put("$folder/.htaccess", self::ISI);
    $this->pasang()->expectsOutputToContain('Sudah diuji: IP yang diblokir ditolak Apache')->assertSuccessful()->run();
    $this->assertSame($baru = "$blok\n\n" . self::ISI, File::get("$folder/.htaccess"), 'alamatnya relatif, jadi sama di semua server');
    $this->assertSame([self::ISI], $this->cadangan());

    $this->pasang()->expectsOutputToContain('sudah benar')->assertSuccessful()->run();
    $this->assertSame($baru, File::get("$folder/.htaccess"));
    $this->assertCount(1, $this->cadangan(), 'diulang: tidak ada yang berubah');

    File::put("$folder/.htaccess", "# atas\n# BEGIN Threatwatch\nversi lama \$1\n# END Threatwatch\n# milik aplikasi\n");
    $this->pasang()->run();
    $this->assertSame("# atas\n$blok\n# milik aplikasi\n", File::get("$folder/.htaccess"));
  }

  public function test_domain_di_folder_terpisah_dari_proyek(): void
  {
    [$publik, $web] = $this->terpisah();
    $blok = trim(File::get(self::STUB));

    $this->pasang()->expectsOutputToContain("Folder website: $web")->expectsOutputToContain('Sudah diuji: IP yang diblokir ditolak Apache')->assertSuccessful()->run();
    $terpasang = File::get("$web/.htaccess");
    $this->assertStringContainsString('RewriteCond ' . realpath(storage_path()) . '/framework/threatwatch/blokir/%{REMOTE_ADDR} -f', $terpasang);
    $this->assertStringNotContainsString('%{DOCUMENT_ROOT}/../storage', $terpasang);
    $this->assertStringEndsWith("# END Threatwatch\n\n" . self::ISI, $terpasang);
    $this->assertSame("$blok\n\n" . self::ISI, File::get("$publik/.htaccess"), 'yang ikut git tetap relatif');

    // Bloknya ditempel apa adanya: ada, tetapi alamatnya bukan folder aplikasi ini.
    File::put("$web/.htaccess", "$blok\n\n" . self::ISI);
    $this->assertSame('salah', $this->keadaan());
    $this->pasang()->run();
    $this->assertSame($terpasang, File::get("$web/.htaccess"));
    $this->assertSame('baik', $this->keadaan());

    // Ditempel di bawah aturan lain, jadi terlewati.
    File::put("$web/.htaccess", "RewriteRule ^a$ /b [L]\n" . strstr($terpasang, "\n\n" . self::ISI, true) . "\n# bawah\n");
    $this->assertSame('salah', $this->keadaan());
    $this->pasang()->run();
    $this->assertSame(strstr($terpasang, "\n\n" . self::ISI, true) . "\n\nRewriteRule ^a$ /b [L]\n# bawah\n", File::get("$web/.htaccess"));

    $this->assertSame([], File::glob(storage_path('framework/threatwatch/letak*')), 'rahasianya tidak ditinggal');
    $this->assertSame([], File::files(storage_path('framework/threatwatch/blokir')), 'IP yang dipakai menguji dilepas lagi');
  }

  public function test_folder_public_berupa_symlink_ke_folder_domain(): void
  {
    $web = $this->folder('public_html');
    symlink($web, $this->folder('proyek') . '/public');
    $this->app->usePublicPath("{$this->dasar}/proyek/public");
    $this->app->useStoragePath($this->folder('proyek/storage'));
    $this->situs($web);
    File::put("$web/.htaccess", self::ISI);

    $this->pasang()->expectsOutputToContain('Sudah diuji')->run();
    $terpasang = File::get("$web/.htaccess");
    $this->assertStringContainsString('RewriteCond ' . realpath(storage_path()) . '/framework', $terpasang);
    $this->assertSame(1, substr_count($terpasang, '# BEGIN Threatwatch'));

    // Situsnya sedang tidak bisa dibuka dari terminal: alamat yang sudah benar tidak boleh kembali menjadi relatif.
    $this->mati = true;
    $this->pasang()->run();
    $this->assertSame($terpasang, File::get("$web/.htaccess"));
    $this->assertSame('baik', $this->keadaan());
  }

  public function test_seluruh_proyek_di_folder_domain(): void
  {
    $web = $this->folder('proyek');
    $this->app->setBasePath($web);
    $this->app->usePublicPath($this->folder('proyek/public'));
    $this->app->useStoragePath($this->folder('proyek/storage'));
    $this->situs($web, "$web/public/index.php");
    File::put("$web/.htaccess", self::ISI);
    File::put("$web/public/.htaccess", self::ISI);

    $this->pasang()->expectsOutputToContain('Sudah diuji')->run();
    foreach ([$web, "$web/public"] as $folder) {
      $this->assertSame(trim(File::get(self::STUB)) . "\n\n" . self::ISI, File::get("$folder/.htaccess"));
    }
  }

  public function test_situs_galat_mengembalikan_yang_lama(): void
  {
    [, $web] = $this->terpisah();
    $this->rusak = true;

    $this->pasang()->expectsOutputToContain('sudah dikembalikan seperti semula')->doesntExpectOutputToContain('Sudah diuji')->assertSuccessful()->run();
    $this->assertSame(self::ISI, File::get("$web/.htaccess"));
  }

  public function test_situs_tidak_bisa_dibuka_dari_terminal(): void
  {
    [$publik, $web] = $this->terpisah();
    $this->mati = true;

    $this->pasang()->expectsOutputToContain('Folder website belum bisa dipastikan')->assertSuccessful()->run();
    $this->assertStringStartsWith('# BEGIN Threatwatch', File::get("$publik/.htaccess"));
    $this->assertSame(self::ISI, File::get("$web/.htaccess"));
  }

  public function test_kode_lama_yang_masih_dipakai_web_ditunggu(): void
  {
    [, $web] = $this->terpisah();
    $this->basi = 5;

    $this->pasang()->expectsOutputToContain("Folder website: $web")->expectsOutputToContain('Sudah diuji')->run();
  }

  public function test_apache_yang_tidak_menolak_disebutkan(): void
  {
    $this->terpisah();
    $this->abaikan = true;
    $this->pasang()->expectsOutputToContain('Apache belum menolak IP yang diblokir')->doesntExpectOutputToContain('Sudah diuji')->run();

    $this->ip = '104.16.0.9';
    $this->pasang()->expectsOutputToContain('Apache melihat IP Cloudflare')->run();
    $this->assertSame([], File::files(storage_path('framework/threatwatch/blokir')), 'IP Cloudflare tidak pernah diblokir, juga untuk menguji');
  }

  /** Server dengan beberapa jalur internet: setiap kali membuka situsnya, IP-nya bisa berbeda. */
  public function test_ip_server_yang_berganti_ganti_tetap_bisa_diuji(): void
  {
    $this->terpisah();
    $ips = ['198.51.100.1', '198.51.100.2', '198.51.100.3'];
    $ke = 0;
    $this->sebelum = function () use ($ips, &$ke) {
      $this->ip = $ips[$ke++ % 3];
    };
    $this->pasang()->expectsOutputToContain('Sudah diuji: IP yang diblokir ditolak Apache')->run();

    $this->abaikan = true;
    $this->pasang()->expectsOutputToContain('Apache belum menolak IP yang diblokir')->run();

    // Tidak pernah terpakai dua kali, atau situsnya berhenti menjawab: tidak menuduh Apache.
    $this->abaikan = false;
    $this->sebelum = function () use (&$ke) {
      $this->ip = '198.51.100.' . (10 + $ke++);
    };
    $this->pasang()->expectsOutputToContain('belum bisa diuji dari sini')->doesntExpectOutputToContain('Apache belum menolak')->run();
    $ke = 0;
    $this->sebelum = function () use (&$ke) {
      $this->mati = $ke++ > 0;
    };
    $this->pasang()->expectsOutputToContain('belum bisa diuji dari sini')->doesntExpectOutputToContain('Apache belum menolak')->run();

    $this->assertSame([], File::files(storage_path('framework/threatwatch/blokir')), 'IP yang dipakai menguji dilepas lagi');
  }

  public function test_menguji_tidak_melepas_ip_yang_memang_diblokir(): void
  {
    $this->terpisah();
    File::ensureDirectoryExists($folder = storage_path('framework/threatwatch/blokir'));
    $ke = 0;
    $this->sebelum = function () use (&$ke) {
      $this->ip = $ke++ ? '198.51.100.2' : '198.51.100.1';
    };
    File::put("$folder/198.51.100.2", 'milik pengelola');

    $this->pasang()->expectsOutputToContain('Sudah diuji')->run();
    $this->assertSame(['198.51.100.2'], array_map(fn ($f) => $f->getFilename(), File::files($folder)));
    $this->assertSame('milik pengelola', File::get("$folder/198.51.100.2"));
  }

  public function test_alamat_yang_memuat_spasi_tidak_ditulis(): void
  {
    [, $web] = $this->terpisah('simpanan saya');

    $this->pasang()->expectsOutputToContain('memuat spasi')->run();
    $this->assertSame(self::ISI, File::get("$web/.htaccess"));
  }

  public function test_letak_folder_hanya_dijawab_untuk_rahasia_yang_benar(): void
  {
    [, $web] = $this->terpisah();
    $server = ['DOCUMENT_ROOT' => $web, 'SCRIPT_FILENAME' => "$web/index.php", 'SERVER_SOFTWARE' => 'Apache', 'REMOTE_ADDR' => self::TAMU];
    $tanya = fn (string $isi) => $this->withServerVariables($server)->get('/apa-saja', ['X-Threatwatch-Letak' => $isi]);
    $berkas = storage_path('framework/threatwatch/letak');

    $tanya(hash('sha256', ''))->assertNotFound();
    File::ensureDirectoryExists(dirname($berkas));
    File::put($berkas, 'rahasia-sekali-pakai');
    $tanya('rahasia-sekali-pakai')->assertNotFound();
    $jawab = $tanya(hash('sha256', 'rahasia-sekali-pakai'))->assertOk()->assertJson(['folder' => $web, 'akar' => $web, 'ip' => self::TAMU, 'apache' => true]);
    $this->assertSame(hash_hmac('sha256', $jawab->getContent(), 'rahasia-sekali-pakai'), $jawab->headers->get('X-Threatwatch-Tanda'));
    $this->assertStringNotContainsString('rahasia-sekali-pakai', $jawab->getContent() . $jawab->headers);
    $this->assertSame(2, Kunjungan::count(), 'pertanyaan yang sah tidak dicatat di Log Keamanan');

    touch($berkas, time() - 121);
    $tanya(hash('sha256', 'rahasia-sekali-pakai'))->assertNotFound();

    // Dua yang bertanya di saat yang sama, masing-masing dengan berkasnya sendiri.
    foreach (['satu', 'dua'] as $rahasia) {
      File::put("$berkas-" . hash('sha256', $rahasia), $rahasia);
    }
    foreach (['satu', 'dua'] as $rahasia) {
      $jawab = $tanya(hash('sha256', $rahasia))->assertOk();
      $this->assertSame(hash_hmac('sha256', $jawab->getContent(), $rahasia), $jawab->headers->get('X-Threatwatch-Tanda'));
    }
    $tanya(hash('sha256', 'tiga'))->assertNotFound();
    $tanya('../letak')->assertNotFound();
  }

  public function test_sebab_situs_tidak_menjawab(): void
  {
    [, $web] = $this->terpisah();
    $sisa = storage_path('framework/threatwatch/letak-sisa');
    File::ensureDirectoryExists(dirname($sisa));
    File::put($sisa, 'x');
    touch($sisa, time() - 121);
    $htaccess = app(Htaccess::class);

    $this->basi = 99;
    $this->assertNull($htaccess->tanya(kali: 1));
    $this->assertSame('dijawab 404', $htaccess->sebab());
    $this->assertFileDoesNotExist($sisa, 'ditinggal proses yang mati di tengah jalan');

    $this->mati = true;
    $this->assertNull($htaccess->tanya(kali: 1));
    $this->assertSame('tidak dijawab', $htaccess->sebab());

    [$this->mati, $this->basi] = [false, 0];
    $this->assertSame($web, $htaccess->tanya(kali: 1)['folder']);
    $this->assertNull($htaccess->sebab());
  }

  /** Server yang IP keluarnya berganti-ganti, dan hanya sebagian yang ditolak pihak lain. */
  public function test_jawaban_403_dicoba_lagi_sebelum_menyerah(): void
  {
    [, $web] = $this->terpisah();
    $kali = 0;
    $sisa = 5;
    $this->tolak = function () use (&$kali, &$sisa) {
      $kali++;

      return $sisa-- > 0;
    };
    $this->assertSame($web, app(Htaccess::class)->tanya(kali: 1)['folder']);
    $this->assertSame(6, $kali);

    [$kali, $sisa] = [0, INF];
    $htaccess = app(Htaccess::class);
    $this->assertNull($htaccess->tanya(kali: 1));
    $this->assertSame('dijawab 403', $htaccess->sebab());
    $this->assertSame(0, $kali % 6, 'enam kali di setiap jalan');
  }

  public function test_dasbor_memperingatkan_dan_memasang(): void
  {
    [, $web] = $this->terpisah();
    $this->withoutMiddleware([ValidateCsrfToken::class]);
    $server = ['DOCUMENT_ROOT' => $web, 'SCRIPT_FILENAME' => "$web/index.php", 'SERVER_SOFTWARE' => 'Apache/2.4', 'REMOTE_ADDR' => self::TAMU];
    $this->withServerVariables($server)->sebagaiAdmin();
    $tombol = 'action="' . route('threatwatch.htaccess') . '"';

    $this->get('/threatwatch')->assertOk()->assertSee('belum ada di public_html/.htaccess')->assertSee($tombol, false)->assertSee('>Pasang</button>', false);
    $this->mati = true; // tidak bisa dibuka dari server ini: tetap dipasang, tanpa diuji
    $this->post('/threatwatch/htaccess')->assertSessionHasNoErrors()->assertSessionHas('threatwatch', fn (string $p) => str_contains($p, 'ditambahkan di paling atas') && ! str_contains($p, 'Sudah diuji'));
    $this->assertStringContainsString(realpath(storage_path()), File::get("$web/.htaccess"));
    $this->get('/threatwatch')->assertSee('Ikut tertutup bagi IP yang diblokir.')->assertDontSee($tombol, false);

    $this->mati = false;
    File::put("$web/.htaccess", trim(File::get(self::STUB)) . "\n");
    $this->get('/threatwatch')->assertSee('public_html/.htaccess salah alamat')->assertSee('>Betulkan</button>', false);
    $this->post('/threatwatch/htaccess')->assertSessionHas('threatwatch', fn (string $p) => str_contains($p, 'diperbarui') && str_contains($p, 'Sudah diuji'));

    $this->rusak = true;
    File::put("$web/.htaccess", self::ISI);
    $this->post('/threatwatch/htaccess')->assertSessionHasErrors('htaccess');
    $this->assertSame(self::ISI, File::get("$web/.htaccess"));

    $this->withServerVariables(['SERVER_SOFTWARE' => 'nginx/1.27'] + $server)->get('/threatwatch')->assertSee('Ikut tertutup bagi IP yang diblokir.');
  }

  private const ISI = "RewriteEngine On\n# milik aplikasi\n";

  private string $dasar;

  private string $ip = '127.0.0.1';

  /** Keadaan server tiruan: mati = tidak bisa dibuka, rusak = galat setelah .htaccess diubah, abaikan = Apache tidak menolak. */
  private bool $mati = false;

  private bool $rusak = false;

  private bool $abaikan = false;

  /** Sekian jawaban pertama masih dari kode lama, yang belum mengenal pertanyaannya. */
  private int $basi = 0;

  /** Permintaan ini ditolak pihak lain sebelum sampai ke Apache? */
  private ?\Closure $tolak = null;

  /** Dijalankan setiap kali situsnya dibuka. */
  private ?\Closure $sebelum = null;

  protected function setUp(): void
  {
    parent::setUp();
    $this->dasar = sys_get_temp_dir() . '/tw-letak-' . bin2hex(random_bytes(4));
    Sleep::fake();
  }

  protected function tearDown(): void
  {
    @unlink(config_path('threatwatch.php'));
    parent::tearDown();
    File::deleteDirectory($this->dasar);
  }

  private function folder(string $nama): string
  {
    File::ensureDirectoryExists("{$this->dasar}/$nama");

    return "{$this->dasar}/$nama";
  }

  /** Domain di public_html, proyeknya di folder lain. */
  private function terpisah(string $simpanan = 'proyek/storage'): array
  {
    [$publik, $web] = [$this->folder('proyek/public'), $this->folder('public_html')];
    $this->app->usePublicPath($publik);
    $this->app->useStoragePath($this->folder($simpanan));
    $this->situs($web);
    File::put("$publik/.htaccess", self::ISI);
    File::put("$web/.htaccess", self::ISI);

    return [$publik, $web];
  }

  /** Server tiruan: "Apache" menolak menurut .htaccess-nya, selain itu Threatwatch yang menjawab. */
  private function situs(string $akar, ?string $skrip = null): void
  {
    File::put($skrip ??= "$akar/index.php", '');
    Http::fake(function (Permintaan $kirim) use ($akar, $skrip) {
      $this->sebelum && ($this->sebelum)();
      if ($this->mati) {
        throw new ConnectionException('ditolak');
      }
      if ($this->tolak && ($this->tolak)()) {
        return Http::response('ditolak pihak lain', 403);
      }
      if ($this->basi-- > 0) {
        return Http::response('tidak ada', 404);
      }
      $isi = File::get("$akar/.htaccess");
      if ($this->rusak && str_contains($isi, 'BEGIN Threatwatch')) {
        return Http::response('galat', 500);
      }
      preg_match_all('~RewriteCond (\S+)/%\{REMOTE_ADDR\} -f~', $isi, $m);
      foreach ($this->abaikan ? [] : $m[1] as $blokir) {
        if (is_file(str_replace('%{DOCUMENT_ROOT}', $akar, $blokir) . "/{$this->ip}")) {
          return Http::response('ditolak', 403);
        }
      }

      $masuk = Request::create($kirim->url(), server: ['DOCUMENT_ROOT' => $akar, 'SCRIPT_FILENAME' => $skrip, 'SERVER_SOFTWARE' => 'Apache', 'REMOTE_ADDR' => $this->ip]);
      $masuk->headers->set('X-Threatwatch-Letak', $kirim->header('X-Threatwatch-Letak')[0]);
      $jawab = Htaccess::jawab($masuk);

      return $jawab ? Http::response($jawab->getContent(), 200, array_map(fn ($h) => $h[0], $jawab->headers->all())) : Http::response('tidak ada', 404);
    });
  }

  private function pasang(): PendingCommand
  {
    return $this->artisan('threatwatch:install');
  }

  private function keadaan(): string
  {
    $web = "{$this->dasar}/public_html";

    return Htaccess::keadaan(['folder' => $web, 'akar' => $web, 'ip' => self::TAMU, 'apache' => true]);
  }

  private function cadangan(): array
  {
    return array_map(File::get(...), glob(storage_path('framework/threatwatch/htaccess-lama-*')));
  }
}
