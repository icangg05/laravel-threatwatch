<?php

namespace Threatwatch\Tests;

use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\DataProvider;
use Threatwatch\BotResmi;
use Threatwatch\DaftarBlokir;
use Threatwatch\Detektor;
use Threatwatch\LinkTerlarang;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;
use Threatwatch\Pengaturan;

class LinkTerlarangTest extends TestCase
{
  /** Contoh di README. */
  private const WORDPRESS = [
    '*/wp-login*', '*/wp-admin*', '*/wp-config*', '*/wp-content/plugins/*', '*/wp-content/*.php', '*/wp-includes/*.php',
    '*/wp-includes/js/json2.js', '*/wp-json/batch/*', '*/xmlrpc.php', '*/wlwmanifest.xml',
  ];

  protected function lindungi(array $lain = []): void
  {
    parent::lindungi($lain + ['link_terlarang' => self::WORDPRESS]);
  }

  /** @return array{int, string} lama blokir yang sedang berlaku dalam jam, dan alasannya */
  private function blokir(string $ip = self::TAMU): array
  {
    $b = Blokir::aktif()->where('jaring', $ip)->sole();

    return [(int) round(now()->diffInHours($b->sampai)), $b->alasan];
  }

  public static function alamat(): array
  {
    return [
      'login' => ['/wp-login.php', true], 'garis miring ganda' => ['//wp-login.php', true], 'huruf besar' => ['/WP-Login.PHP', true], 'tersamar' => ['/%77p-login.php', true],
      'tanpa akhiran' => ['/wp-admin', true], 'dengan garis miring' => ['/wp-admin/', true], 'halaman di dalamnya' => ['/wp-admin/css', true], 'di folder lain' => ['/berita/xmlrpc.php', true],
      'dengan query' => ['/xmlrpc.php?rsd', true], 'plugin' => ['/wp-content/plugins/x/readme.txt', true], 'skrip di wp-content' => ['/wp-content/filefuns.php', true],
      'skrip di unggahan' => ['/wp-content/uploads/2019/07/x.php', true], 'cadangan konfigurasi' => ['/wp-config.php.bak', true], 'skrip yang ditulis di daftar' => ['/wordpress/wp-includes/js/json2.js', true],
      'api yang disalahgunakan' => ['/a/wp-json/batch/v1', true], 'manifes' => ['//blog/wp-includes/wlwmanifest.xml', true],

      'gambar berita lama' => ['/wp-content/uploads/2019/02/IMG_0811-1024x683.jpg', false], 'dokumen lama' => ['/wp-content/uploads/2019/05/SPP-KRK.pdf', false],
      'gambar plugin' => ['/wp-content/plugins/x/gambar.png', false], 'css admin' => ['/wp-admin/css/login.min.css', false], 'skrip lain' => ['/wp-includes/js/jquery/jquery.js', false],
      'gambar tema' => ['/wp-content/themes/lama/images/besar.png', false], 'pembaca berita' => ['/wp-json/wp/v2/posts?per_page=30', false], 'cari' => ['/cari?q=/wp-login.php', false],
      'mirip' => ['/panduan-wp-login', false], 'tulisan' => ['/pindah-dari-wordpress', false], 'beranda' => ['/', false],
    ];
  }

  #[DataProvider('alamat')]
  public function test_contoh_daftar_wordpress(string $alamat, bool $kena): void
  {
    app(Pengaturan::class)->simpan(['link_terlarang' => self::WORDPRESS]);
    $this->assertSame($kena, (bool) app(Detektor::class)->alamat(\Illuminate\Http\Request::create('http://localhost' . $alamat))?->langsung);
  }

  public function test_daftar_yang_luas_tidak_menjebak_pembaca_berita_lama(): void
  {
    $kena = fn (string $alamat) => (bool) app(Detektor::class)->alamat(\Illuminate\Http\Request::create('http://localhost' . $alamat))?->langsung;
    $berkas = ['/wp-content/uploads/2019/05/SPP-KRK.pdf', '/wp-content/uploads/2019/05/a.docx', '/wp-content/uploads/2019/05/foto.jpg', '/wp-content/themes/lama/style.css'];
    $lain = ['/wp-content/uploads/x.php', '/wp-content/uploads', '/wp-json', '/wp-content/dokumen.pdf'];

    app(Pengaturan::class)->simpan(['link_terlarang' => ['/wp-*']]);
    $this->assertSame([[false, false, false, false], [true, true, true, true]], [array_map($kena, $berkas), array_map($kena, $lain)]);
    app(Pengaturan::class)->simpan(['link_terlarang' => ['/wp-content/*.pdf']]);
    $this->assertSame([true, false, false, false], array_map($kena, $berkas), 'akhirannya ditulis sendiri');
  }

  public function test_diblokir_sejak_percobaan_pertama(): void
  {
    $this->lindungi();
    $this->get('/wp-login.php')->assertForbidden()->assertSee('jaringan Anda');
    $this->get('/')->assertForbidden();
    $this->assertSame([24, 'Cari celah WordPress'], $this->blokir());
    $this->assertSame('otomatis', Blokir::sole()->sumber);
    $k = Kunjungan::orderBy('id')->first();
    $this->assertSame(['serangan', 403, true], [$k->jenis, $k->status, $k->memblokir]);

    // Kembali setelah blokirnya habis: tangga yang sama dengan serangan.
    foreach ([[25, 7, 'Blokir ke-2: '], [7 * 24 + 1, 30, 'Blokir ke-3: ']] as [$jam, $hari, $awalan]) {
      $this->travel($jam)->hours();
      $this->get('/')->assertOk();
      $this->get('/xmlrpc.php')->assertForbidden();
      $this->assertSame([$hari * 24, "{$awalan}Cari celah WordPress"], $this->blokir());
    }
  }

  public function test_lama_blokir_mengikuti_pengaturan(): void
  {
    foreach ([21600 => 6, 864000 => 240] as $detik => $jam) {
      $this->dari("36.85.2.$jam")->lindungi(['lama_blokir_link' => $detik, 'lama_blokir' => 172800]);
      $this->get('/wp-login.php')->assertForbidden();
      $this->assertSame($jam, $this->blokir("36.85.2.$jam")[0]);
    }
    $this->travel(241)->hours();
    $this->get('/wp-login.php')->assertForbidden();
    $this->assertSame(240, $this->blokir('36.85.2.240')[0], 'tangganya tidak pernah lebih pendek dari Pengaturan');
  }

  public function test_link_sendiri(): void
  {
    Route::middleware('web')->get('/promo-lama', fn () => 'masih ada');
    $this->lindungi(['link_terlarang' => ['/promo-lama', '/rahasia*', '*/.env*']]);
    $this->get('/wp-login.php')->assertNotFound();
    $this->get('/promo-lama')->assertOk();
    $this->get('/promo-lama/lain')->assertNotFound();
    $this->get('/bagian/rahasia')->assertNotFound();
    $this->get('/')->assertOk();
    $this->get('/rahasia-negara/2026?x=1')->assertForbidden();
    $this->assertSame([24, 'Buka link terlarang'], $this->blokir());

    $this->dari('36.85.1.3')->get('/app/.env.local')->assertForbidden()->assertSee('jaringan Anda');
    $this->assertSame([24, 'Cari file rahasia (.env, .git)'], $this->blokir('36.85.1.3'));
  }

  public function test_awalnya_kosong_dan_memakai_batas_biasa(): void
  {
    $this->assertSame([], config('threatwatch.aturan.link_terlarang'));
    app(Pengaturan::class)->simpan(['mode' => 'lindungi']);
    foreach ([404, 404, 403] as $status) {
      $this->get('/wp-login.php')->assertStatus($status);
    }
    $this->assertSame(48, $this->blokir()[0]);
  }

  public function test_mode_pantau_hanya_mengusulkan(): void
  {
    app(Pengaturan::class)->simpan(['link_terlarang' => self::WORDPRESS]);
    $this->get('/wp-login.php')->assertNotFound();
    $this->assertSame([true, 'Cari celah WordPress'], [Blokir::sole()->usulan, Blokir::sole()->alasan]);
    $this->get('/')->assertOk();
  }

  public function test_jaringan_yang_pernah_login_memakai_batas_biasa(): void
  {
    $this->withoutMiddleware([ValidateCsrfToken::class]);
    $this->lindungi();
    $this->akun();
    $this->dari('2404:c0:1:2::5')->post('/login', ['email' => 'budi@contoh.go.id', 'password' => 'rahasia-benar'])->assertOk();
    $this->dari('2404:c0:1:2::9'); // perangkat lain di jaringan yang sama
    foreach ([404, 404, 403] as $status) {
      $this->get('/wp-login.php')->assertStatus($status);
    }
    $this->assertSame(48, $this->blokir('2404:c0:1:2')[0], 'lamanya mengikuti batas serangan');

    $this->dari('36.85.1.3')->post('/login', ['email' => 'budi@contoh.go.id', 'password' => 'salah'])->assertStatus(422);
    $this->get('/wp-login.php')->assertForbidden();
  }

  public function test_perayap_asli_dan_daftar_putih_tidak_diblokir(): void
  {
    $this->lindungi(['daftar_putih' => ['36.85.1.9']]);
    $google = ['User-Agent' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'];
    $this->app->bind(BotResmi::class, fn () => new BotResmi(fn ($ip) => $ip === '66.249.66.1' ? 'crawl.googlebot.com' : false, fn () => ['66.249.66.1']));
    $this->dari('66.249.66.1')->get('/wp-login.php', $google)->assertNotFound();
    $this->dari('36.85.1.9')->get('/wp-login.php')->assertNotFound();
    $this->assertSame(0, Blokir::count());
    $this->dari(self::TAMU)->get('/wp-login.php', $google)->assertForbidden();
  }

  public function test_setelah_dilepas_hitungannya_dari_awal(): void
  {
    $this->lindungi();
    $this->get('/wp-login.php')->assertForbidden();
    $this->travel(5)->minutes();
    app(DaftarBlokir::class)->lepas(self::TAMU, 'Budi');
    $this->get('/')->assertOk();
    $this->travel(5)->seconds();
    $this->get('/wp-login.php')->assertForbidden();
    $this->assertSame([24, 'Cari celah WordPress'], $this->blokir());
  }

  public function test_config_lama_mendapat_nilai_awalnya(): void
  {
    config(['threatwatch.aturan' => array_diff_key(config('threatwatch.aturan'), ['link_terlarang' => 1, 'lama_blokir_link' => 1])]);
    $aturan = $this->app->make(Pengaturan::class);
    $this->assertSame([[], 86400], [$aturan->ambil('link_terlarang'), $aturan->ambil('lama_blokir_link')]);
    $this->lindungi();
    $this->get('/wp-login.php')->assertForbidden();
  }

  public function test_bentuk_baku(): void
  {
    foreach ([
      'https://contoh.go.id/WP-Admin/?a=1#b' => '/wp-admin', 'wp-login.php' => '/wp-login.php', '*/wp-admin*' => '*/wp-admin*', '//a//b/' => '/a/b',
      '/unduh%20lama' => '/unduh lama', '/' => '/', 'https://contoh.go.id' => '/', '*' => '*', '*.php' => '*.php',
    ] as $tulis => $baku) {
      $this->assertSame($baku, LinkTerlarang::baku($tulis), $tulis);
    }
  }

  public function test_pengaturan_disimpan_dan_yang_berbahaya_ditolak(): void
  {
    Route::middleware('web')->get('/ppid/{jenis}/{slug?}', fn () => 'ppid');
    Route::middleware('web')->get('/data/{id?}', fn () => 'data');
    $this->sebagaiAdmin();
    $isi = ['mode' => 'pantau', 'serangan' => 3, 'lama_blokir' => 172800, 'banyak_404' => 30, 'permintaan_per_menit' => 240, 'gagal_login' => 6, 'gagal_akun' => 10,
      'lama_blokir_login' => 3600, 'lama_blokir_link' => 432000, 'lama_blokir_luar' => 86400, 'lama_ingat' => 604800];
    $simpan = fn (string $link) => $this->post('/threatwatch/pengaturan', ['link_terlarang' => $link] + $isi);

    $this->get('/threatwatch/pengaturan')->assertSee('placeholder="Contoh: */wp-admin*"></textarea>', false)->assertSee('<option value="86400" selected>1 hari', false);
    $contoh = trim(explode('```', explode('### Link terlarang', file_get_contents(__DIR__ . '/../README.md'))[1])[1]);
    $this->assertSame(self::WORDPRESS, explode("\n", $contoh), 'contoh di README');
    $simpan($contoh)->assertSessionHasNoErrors();
    $this->assertSame(self::WORDPRESS, app(Pengaturan::class)->ambil('link_terlarang'));

    $simpan("https://contoh.go.id/WP-Admin/\r\n/wp-admin\r\nwp-login.php\r\n/wp-*\r\n*/.env")->assertSessionHasNoErrors();
    $aturan = $this->app->make(Pengaturan::class);
    $this->assertSame([['/wp-admin', '/wp-login.php', '/wp-*', '*/.env'], 432000], [$aturan->ambil('link_terlarang'), $aturan->ambil('lama_blokir_link')]);

    foreach (['/', '*', '/*', '/a*', '*.pdf', '*/*.jpg', '/ppid*', '/ppid/*', '*ppid*', '/data', '/login', '/threatwatch*'] as $salah) {
      $simpan("/aman\n$salah")->assertSessionHasErrors('link_terlarang');
    }
    $this->assertStringContainsString('(/ppid/{jenis}/{slug?})', LinkTerlarang::tolak('/ppid*'));
    $this->assertStringContainsString('terlalu luas', LinkTerlarang::tolak('/a*'));
    $this->post('/threatwatch/pengaturan', array_diff_key($isi, ['lama_blokir_link' => 1]))->assertSessionHasErrors('lama_blokir_link');
    $this->assertSame(['/wp-admin', '/wp-login.php', '/wp-*', '*/.env'], $this->app->make(Pengaturan::class)->ambil('link_terlarang'), 'yang ditolak tidak mengubah apa pun');

    $simpan('')->assertSessionHasNoErrors();
    $this->assertSame([], $this->app->make(Pengaturan::class)->ambil('link_terlarang'));
  }
}
