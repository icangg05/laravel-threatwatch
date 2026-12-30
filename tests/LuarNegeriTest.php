<?php

namespace Threatwatch\Tests;

use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use PHPUnit\Framework\Attributes\DataProvider;
use Threatwatch\BotResmi;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;
use Threatwatch\Pengaturan;

class LuarNegeriTest extends TestCase
{
  private const ISI = ['mode' => 'pantau', 'serangan' => 3, 'lama_blokir' => 172800, 'banyak_404' => 30, 'permintaan_per_menit' => 240, 'gagal_login' => 6,
    'lama_blokir_login' => 3600, 'lama_blokir_link' => 86400, 'lama_blokir_luar' => 86400, 'lama_ingat' => 604800];

  protected function setUp(): void
  {
    parent::setUp();
    $this->withoutMiddleware([ValidateCsrfToken::class]);
  }

  private function nyalakan(array $lain = []): void
  {
    $this->lindungi($lain + ['luar_negeri' => true]);
  }

  private function dariNegara(?string $kode, string $ip = self::TAMU): static
  {
    $this->flushHeaders();

    return $this->dari($ip)->withHeaders($kode === null ? [] : ['CF-IPCountry' => $kode]);
  }

  /** @return array{int, string, string} lama blokir yang berlaku dalam jam, alasannya, dan sumbernya */
  private function blokir(string $ip = self::TAMU): array
  {
    $b = Blokir::aktif()->where('jaring', $ip)->sole();

    return [(int) round(now()->diffInHours($b->sampai)), $b->alasan, $b->sumber];
  }

  private function gagalLogin(string $email = 'budi@contoh.go.id')
  {
    return $this->post('/login', ['email' => $email, 'password' => 'salah']);
  }

  public function test_awalnya_mati(): void
  {
    $this->lindungi();
    $this->dariNegara('NL');
    $this->get('/phpinfo.php')->assertNotFound();
    $this->gagalLogin()->assertStatus(422);
    $this->get('/')->assertOk();
    $this->assertSame([false, ['ID'], 86400], array_map(app(Pengaturan::class)->ambil(...), ['luar_negeri', 'negara_kecuali', 'lama_blokir_luar']));
    $this->assertSame('NL', Kunjungan::first()->negara);
  }

  public function test_serangan_diblokir_sejak_kejadian_pertama_lalu_bertingkat(): void
  {
    $this->nyalakan();
    $this->dariNegara('NL')->get('/phpinfo.php')->assertForbidden()->assertSee('jaringan Anda');
    $this->assertSame([24, 'Cari file rahasia (.env, .git)', 'otomatis'], $this->blokir());
    $this->assertSame([403, true], [Kunjungan::sole()->status, Kunjungan::sole()->memblokir]);

    foreach ([[25, 7, 'Blokir ke-2: '], [7 * 24 + 1, 30, 'Blokir ke-3: ']] as [$jam, $hari, $awalan]) {
      $this->travel($jam)->hours();
      $this->get('/')->assertOk();
      $this->post('/kontak', ['isi' => "1' OR '1'='1"])->assertForbidden();
      $this->assertSame([$hari * 24, "{$awalan}Coba suntik database (SQL injection)", 'otomatis'], $this->blokir());
    }
  }

  public function test_gagal_login_diblokir_sejak_kejadian_pertama(): void
  {
    $this->akun();
    $this->nyalakan(['lama_blokir_luar' => 432000]);
    $this->dariNegara('CN')->gagalLogin()->assertForbidden()->assertSee('Akses dibatasi');
    $this->assertSame([120, 'Gagal login dari luar negeri', 'otomatis'], $this->blokir());

    $this->dariNegara('CN', '36.85.1.3')->gagalLogin('admin')->assertForbidden();
    $this->assertSame([120, 'Coba login nama terlarang: admin', 'otomatis'], $this->blokir('36.85.1.3'));

    // Kembali setelah blokirnya habis: ikut tangga serangan, bukan tangga login yang lebih ringan.
    $this->travel(121)->hours();
    $this->dariNegara('CN')->gagalLogin()->assertForbidden();
    $this->assertSame([7 * 24, 'Blokir ke-2: Gagal login dari luar negeri', 'otomatis'], $this->blokir());
  }

  public function test_mode_pantau_mengusulkan_serangan_dan_memblokir_gagal_login(): void
  {
    app(Pengaturan::class)->simpan(['luar_negeri' => true]);
    $this->dariNegara('NL')->get('/phpinfo.php')->assertNotFound();
    $this->assertSame([true, 'Cari file rahasia (.env, .git)'], [Blokir::sole()->usulan, Blokir::sole()->alasan]);
    $this->get('/')->assertOk();
    $this->dariNegara('NL', '36.85.1.3')->gagalLogin()->assertForbidden();
  }

  public static function batasBiasa(): array
  {
    return ['Indonesia' => ['ID'], 'negara lain yang dikecualikan' => ['MY'], 'tidak diketahui' => [null], 'tidak dikenali Cloudflare' => ['XX'], 'header rusak' => ['nl; x']];
  }

  #[DataProvider('batasBiasa')]
  public function test_yang_tetap_memakai_batas_biasa(?string $kode): void
  {
    $this->nyalakan(['negara_kecuali' => ['ID', 'MY']]);
    $this->dariNegara($kode);
    foreach ([404, 404, 403] as $status) {
      $this->get('/phpinfo.php')->assertStatus($status);
    }
    $this->assertSame(48, $this->blokir()[0]);
    $this->dariNegara($kode, '36.85.1.3')->gagalLogin()->assertStatus(422);
  }

  public function test_jaringan_tor_dihitung_luar_negeri(): void
  {
    $this->nyalakan();
    $this->dariNegara('T1')->get('/phpinfo.php')->assertForbidden();
    $this->assertSame('T1', Kunjungan::sole()->negara);
  }

  public function test_yang_bukan_serangan_tidak_berubah(): void
  {
    $this->nyalakan();
    $this->dariNegara('US');
    $this->get('/')->assertOk();
    $this->get('/berita-lama.html')->assertNotFound();
    $this->get('/wp-content/uploads/2019/05/SPP-KRK.pdf')->assertNotFound();
    // Pratinjau link dan halaman lama yang tersimpan memintanya sendiri.
    $this->get('/wp-content/themes/lama/images/besar.png')->assertNotFound();
    $this->get('/config.json', ['Referer' => 'http://localhost/profil'])->assertNotFound();
    $this->get('/')->assertOk();
    $this->assertSame(0, Blokir::count());
    $this->get('/wp-content/themes/lama/style.css', ['Referer' => 'http://localhost/'])->assertForbidden(); // yang ketiga: batas biasa
    $this->assertSame(48, $this->blokir()[0]);
  }

  /** Pemindai mencari /config.js dan /config.json dengan IP baru setiap satu atau dua permintaan, jadi tidak pernah sampai ke batas biasa. */
  public static function dimintaLangsung(): array
  {
    return [
      'config.js' => ['/config.js'], 'config.json' => ['/config.json'], 'config.json huruf besar' => ['/Config.json'], 'skrip' => ['/wp-includes/js/json2.js'],
      'css' => ['/wp-content/themes/lama/style.css'], 'diketik di peramban' => ['/config.js', ['Sec-Fetch-Site' => 'none']],
      'mengaku dari situs lain' => ['/config.js', ['Referer' => 'https://www.google.com/']], 'mirip nama situs ini' => ['/config.js', ['Referer' => 'https://localhost.contoh.com/']],
      'berakhiran sama' => ['/config.js', ['Referer' => 'https://bukanlocalhost/']], 'Referer rusak' => ['/config.js', ['Referer' => 'http:///x']],
    ];
  }

  #[DataProvider('dimintaLangsung')]
  public function test_skrip_dan_config_yang_diminta_langsung_diblokir_sejak_pertama(string $alamat, array $kepala = []): void
  {
    $this->nyalakan();
    $this->dariNegara('US')->get($alamat, $kepala)->assertForbidden();
    $this->assertSame([24, 'otomatis'], [$this->blokir()[0], $this->blokir()[2]]);
  }

  public static function dimuatHalaman(): array
  {
    return [
      'halaman situs ini' => [['Referer' => 'http://localhost/profil']], 'dengan www' => [['Referer' => 'https://www.localhost/']],
      'subdomainnya' => [['Referer' => 'https://berita.localhost/']], 'tanpa Referer' => [['Sec-Fetch-Site' => 'same-origin']], 'halaman yang diarsipkan' => [['Sec-Fetch-Site' => 'cross-site']],
    ];
  }

  #[DataProvider('dimuatHalaman')]
  public function test_skrip_yang_dimuat_halaman_memakai_batas_biasa(array $kepala): void
  {
    $this->nyalakan();
    $this->dariNegara('US');
    foreach (['/config.js' => 404, '/wp-content/themes/lama/style.css' => 404, '/config.json' => 403] as $alamat => $status) {
      $this->get($alamat, $kepala)->assertStatus($status);
    }
    $this->assertSame(48, $this->blokir()[0]);
    // Yang bukan berkas pelengkap tidak bisa berlindung di balik header yang sama.
    $this->dariNegara('US', '36.85.1.3')->get('/phpinfo.php', $kepala)->assertForbidden();
  }

  public function test_perayap_asli_daftar_putih_dan_jaringan_yang_pernah_login(): void
  {
    $this->nyalakan(['daftar_putih' => ['36.85.1.9']]);
    $google = ['User-Agent' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'];
    $this->app->bind(BotResmi::class, fn () => new BotResmi(fn ($ip) => $ip === '66.249.66.1' ? 'crawl.googlebot.com' : false, fn () => ['66.249.66.1']));
    $this->dariNegara('US', '66.249.66.1')->get('/home.php', $google)->assertNotFound();
    $this->dariNegara('US', '36.85.1.9')->get('/phpinfo.php')->assertNotFound();
    $this->gagalLogin()->assertStatus(422);
    $this->assertSame(0, Blokir::count());
    $this->dariNegara('US')->get('/home.php', $google)->assertForbidden();

    $this->akun();
    $this->dariNegara('SA', '36.85.1.3')->post('/login', ['email' => 'budi@contoh.go.id', 'password' => 'rahasia-benar'])->assertOk();
    $this->gagalLogin()->assertStatus(422);
    $this->get('/phpinfo.php')->assertNotFound();
    $this->get('/')->assertOk();
  }

  public function test_gagal_masuk_ke_dasbor_ini_juga_dihitung(): void
  {
    $this->nyalakan();
    \Threatwatch\Akun::buat();
    $this->dariNegara('RU')->post(\Threatwatch\TautanMasuk::alamat(), ['username' => 'threatwatch', 'password' => 'salah'])->assertForbidden();
    $this->assertSame('Gagal login dari luar negeri', $this->blokir()[1]);
  }

  public function test_link_terlarang_memakai_lamanya_sendiri(): void
  {
    $this->nyalakan(['link_terlarang' => ['*/wp-login*'], 'lama_blokir_link' => 21600]);
    $this->dariNegara('NL')->get('/wp-login.php')->assertForbidden();
    $this->assertSame(6, $this->blokir()[0]);
  }

  public function test_config_lama_mendapat_nilai_awalnya(): void
  {
    config(['threatwatch.aturan' => array_diff_key(config('threatwatch.aturan'), ['luar_negeri' => 1, 'negara_kecuali' => 1, 'lama_blokir_luar' => 1])]);
    $aturan = $this->app->make(Pengaturan::class);
    $this->assertSame([false, ['ID'], 86400], array_map($aturan->ambil(...), ['luar_negeri', 'negara_kecuali', 'lama_blokir_luar']));
    $this->nyalakan();
    $this->dariNegara('NL')->get('/phpinfo.php')->assertForbidden();
  }

  public function test_pengaturan(): void
  {
    $this->dariNegara('ID')->sebagaiAdmin();
    $simpan = fn (array $isi) => $this->post('/threatwatch/pengaturan', $isi + self::ISI);
    $kini = fn () => array_map($this->app->make(Pengaturan::class)->ambil(...), ['luar_negeri', 'negara_kecuali', 'lama_blokir_luar']);

    $this->get('/threatwatch/pengaturan')->assertSee('Anda terbaca dari Indonesia')->assertSee('name="negara_kecuali[]" value="ID"', false)
      ->assertDontSee('name="luar_negeri" value="1" checked', false)->assertDontSee('tidak datang lewat sana');
    $simpan(['luar_negeri' => '1', 'negara_kecuali' => ['ID', 'MY', 'ID'], 'negara_tambah' => 'SA', 'lama_blokir_luar' => 432000])->assertSessionHasNoErrors();
    $this->assertSame([true, ['ID', 'MY', 'SA'], 432000], $kini());
    $this->get('/threatwatch/pengaturan')->assertSee('name="luar_negeri" value="1" checked', false)->assertSee('Hapus Arab Saudi');

    foreach ([
      'Pilih minimal satu negara' => ['luar_negeri' => '1'],
      'Anda sekarang terbaca dari Indonesia' => ['luar_negeri' => '1', 'negara_kecuali' => ['MY']],
      'tidak dikenal' => ['luar_negeri' => '1', 'negara_kecuali' => ['ID', 'QQ']],
    ] as $galat => $isi) {
      $simpan($isi)->assertSessionHasErrors();
      $this->assertStringContainsString($galat, implode(' ', session('errors')->all()));
    }
    $simpan(['negara_kecuali' => [['ID']], 'luar_negeri' => '1'])->assertSessionHasErrors('luar_negeri');
    $simpan(['lama_blokir_luar' => 5])->assertSessionHasErrors('lama_blokir_luar');
    $this->assertSame([true, ['ID', 'MY', 'SA'], 432000], $kini(), 'yang ditolak tidak mengubah apa pun');

    $simpan([])->assertSessionHasNoErrors();
    $this->assertSame([false, [], 86400], $kini(), 'dimatikan: daftarnya boleh kosong');
    $this->dariNegara(null)->get('/threatwatch/pengaturan')->assertSee('tidak datang lewat sana');
    $simpan(['luar_negeri' => '1', 'negara_kecuali' => ['ID']])->assertSessionHasNoErrors();

    $this->get('/threatwatch/bendera/SA')->assertOk()->assertHeader('Content-Type', 'image/svg+xml');
    $this->get('/threatwatch/bendera/QQ')->assertNotFound();
    $this->flushSession();
    $this->get('/threatwatch/bendera/SA')->assertNotFound();
  }
}
