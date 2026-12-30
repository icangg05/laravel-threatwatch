<?php

namespace Threatwatch\Tests;

use Illuminate\Contracts\Http\Kernel;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Http\Request;
use PHPUnit\Framework\Attributes\DataProvider;
use Threatwatch\BotResmi;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;

/** Satu penyerang yang berganti IP setiap satu atau dua permintaan. */
class SeranganBergiliranTest extends TestCase
{
  protected function setUp(): void
  {
    parent::setUp();
    $this->withoutMiddleware([ValidateCsrfToken::class]);
  }

  /** @return list<int> status jawaban untuk tiap IP, yang memintanya masing-masing sekali */
  private function bergiliran(string $alamat, int $banyak, int $mulai = 11, array $kepala = []): array
  {
    return array_map(fn (int $i) => $this->dari("36.85.1.$i")->get($alamat, $kepala)->status(), range($mulai, $mulai + $banyak - 1));
  }

  public function test_jaringan_kelima_dan_seterusnya_diblokir_sejak_permintaan_pertama(): void
  {
    $this->lindungi();
    $this->assertSame([404, 404, 404, 404, 403, 403], $this->bergiliran('/config.js', 6));
    $this->assertSame(['36.85.1.15', '36.85.1.16'], Blokir::orderBy('id')->pluck('ip')->all());
    $b = Blokir::first();
    $this->assertSame([48, 'Cari file rahasia (.env, .git), bergiliran dari banyak IP', 'otomatis'], [(int) round(now()->diffInHours($b->sampai)), $b->alasan, $b->sumber]);
    $this->assertSame([true, 403], [Kunjungan::latest('id')->first()->memblokir, Kunjungan::latest('id')->first()->status]);
    $this->dari('36.85.1.15')->get('/')->assertForbidden();
    $this->dari('36.85.1.11')->get('/')->assertOk();

    // Alamat lain dihitung sendiri.
    $this->assertSame([404], $this->bergiliran('/config.json', 1, 30));
  }

  public function test_yang_dihitung_jaringan_bukan_permintaan(): void
  {
    $this->lindungi(['serangan' => 50]);
    foreach (range(1, 8) as $i) {
      $this->dari("2404:c0:1:2::$i")->get('/phpinfo.php')->assertNotFound();
      $this->dari('36.85.1.11')->get('/phpinfo.php')->assertNotFound();
    }
    $this->assertSame([404, 404, 403], $this->bergiliran('/phpinfo.php', 3, 12));
  }

  public function test_hitungannya_satu_jam_terakhir(): void
  {
    $this->lindungi();
    $this->bergiliran('/phpinfo.php', 4);
    $this->travel(61)->minutes();
    $this->assertSame([404, 404, 404, 404], $this->bergiliran('/phpinfo.php', 4, 21));
    $this->travel(59)->minutes();
    $this->assertSame([403], $this->bergiliran('/phpinfo.php', 1, 31));
  }

  /** Alamat seperti /.env selalu ditolak, jadi yang membedakan hanya apakah IP-nya ikut diblokir. */
  public function test_semua_jenis_alamat_dan_alat_pemindai(): void
  {
    $this->lindungi();
    $semua = ['/.env' => [], '/wp-login.php' => [], '/cache.php' => [], '/solr/admin' => [], '/backup.zip' => [], '/' => ['User-Agent' => 'sqlmap/1.8']];
    foreach (array_keys($semua) as $ke => $alamat) {
      $this->flushHeaders()->bergiliran($alamat, 4, $ke * 10 + 11, $semua[$alamat]);
      $this->assertSame($ke, Blokir::count(), $alamat);
      $this->assertSame([403], $this->bergiliran($alamat, 1, $ke * 10 + 15, $semua[$alamat]), $alamat);
      $this->assertStringEndsWith(', bergiliran dari banyak IP', Blokir::latest('id')->first()->alasan);
    }
  }

  public function test_alamatnya_harus_sama_tetapi_query_nya_boleh_berbeda(): void
  {
    $this->lindungi();
    foreach (['/wp-admin/setup.php', '/wp-admin/install.php', '/wp-admin.php', '/wp-admin/', '/wp-login.php'] as $i => $alamat) {
      $this->dari("36.85.1.1$i")->get($alamat)->assertNotFound();
    }
    $this->dari('36.85.1.20')->get('/wp-admin')->assertNotFound();

    foreach ([404, 404, 404, 403] as $i => $status) {
      $this->dari("36.85.1.3$i")->get("/wp-login.php?ke=$i")->assertStatus($status);
    }
    $this->dari('36.85.1.40')->get('/wp-login.php')->assertForbidden();
  }

  public function test_alamat_berisi_byte_rusak_tetap_dihitung(): void
  {
    $this->lindungi();
    foreach (range(1, 5) as $i) {
      $permintaan = Request::create('/', server: ['REMOTE_ADDR' => "36.85.1.1$i"]);
      $permintaan->server->set('REQUEST_URI', "/wp-login.php/\xE9\xFF");
      $this->app->make(Kernel::class)->handle($permintaan);
    }
    $this->assertSame(['/wp-login.php/??'], Kunjungan::distinct()->pluck('alamat')->all());
    $this->assertSame('36.85.1.15', Blokir::sole()->ip);
  }

  public function test_404_biasa_dan_isian_di_halaman_yang_ada_tidak_ikut(): void
  {
    $this->lindungi();
    $this->assertSame(array_fill(0, 8, 404), $this->bergiliran('/berita/yang-sudah-dihapus', 8));
    $this->assertSame(array_fill(0, 8, 404), $this->bergiliran('/build/assets/app-lama.js', 8));
    $this->assertSame(array_fill(0, 8, 403), $this->bergiliran("/cari?q=1' OR '1'='1", 8));
    foreach (range(11, 18) as $i) {
      $this->dari("36.85.1.$i")->post('/kontak', ['isi' => "1' OR '1'='1"])->assertForbidden();
    }
    $this->assertSame(0, Blokir::count());
  }

  public function test_gambar_dan_berkas_yang_dimuat_halaman_tidak_ikut(): void
  {
    $this->lindungi();
    $this->assertSame(array_fill(0, 8, 404), $this->bergiliran('/wp-content/themes/lama/images/besar.png', 8));
    $this->assertSame(array_fill(0, 8, 404), $this->bergiliran('/wp-content/themes/lama/style.css', 8, 21, ['Referer' => 'http://localhost/']));
    $this->flushHeaders();
    $this->assertSame([403], $this->bergiliran('/wp-content/themes/lama/style.css', 1, 41));
  }

  public function test_yang_pernah_login_daftar_putih_dan_perayap_asli(): void
  {
    $this->lindungi(['daftar_putih' => ['36.85.1.50']]);
    $this->app->bind(BotResmi::class, fn () => new BotResmi(fn ($ip) => $ip === '66.249.66.1' ? 'crawl.googlebot.com' : false, fn () => ['66.249.66.1']));
    $this->akun();
    $this->dari('36.85.1.60')->post('/login', ['email' => 'budi@contoh.go.id', 'password' => 'rahasia-benar'])->assertOk();
    $this->app['auth']->forgetGuards();
    $this->flushSession();
    $this->bergiliran('/wp-login.php', 4);

    $this->dari('66.249.66.1')->get('/wp-login.php', ['User-Agent' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'])->assertNotFound();
    $this->flushHeaders();
    $this->dari('36.85.1.50')->get('/wp-login.php')->assertNotFound();
    foreach ([404, 404, 403] as $status) {
      $this->dari('36.85.1.60')->get('/wp-login.php')->assertStatus($status); // batas biasa
    }
    $this->assertSame('Cari celah WordPress', Blokir::sole()->alasan);
  }

  public function test_mode_pantau_hanya_mengusulkan(): void
  {
    $this->assertSame(array_fill(0, 5, 404), $this->bergiliran('/config.js', 5));
    $this->assertSame([true, '36.85.1.15', 'Cari file rahasia (.env, .git), bergiliran dari banyak IP'], [Blokir::sole()->usulan, Blokir::sole()->ip, Blokir::sole()->alasan]);
    $this->dari('36.85.1.15')->get('/')->assertOk();
  }

  public function test_link_terlarang_dan_luar_negeri_memakai_lamanya_sendiri(): void
  {
    $this->lindungi(['luar_negeri' => true, 'link_terlarang' => ['*/wp-login*'], 'lama_blokir_link' => 21600]);
    $this->bergiliran('/config.js', 4);
    $this->dari('36.85.1.70')->get('/config.js', ['CF-IPCountry' => 'NL'])->assertForbidden();
    $this->flushHeaders();
    $this->dari('36.85.1.71')->get('/wp-login.php')->assertForbidden();
    $this->assertSame([[24, 'Cari file rahasia (.env, .git)'], [6, 'Cari celah WordPress']], Blokir::orderBy('id')->get()->map(fn (Blokir $b) => [(int) round(now()->diffInHours($b->sampai)), $b->alasan])->all());
  }

  public static function angka(): array
  {
    return ['dimatikan' => [0, [404, 404, 404, 404, 404, 404]], 'lebih kecil' => [2, [404, 403, 403, 403, 403, 403]], 'config dari versi sebelumnya' => [null, [404, 404, 404, 404, 403, 403]]];
  }

  #[DataProvider('angka')]
  public function test_angkanya_dari_config(?int $angka, array $status): void
  {
    config(['threatwatch' => ['serangan_bergiliran' => $angka] + config('threatwatch')]);
    if ($angka === null) {
      config(['threatwatch' => array_diff_key(config('threatwatch'), ['serangan_bergiliran' => 1])]);
    }
    $this->lindungi();
    $this->assertSame($status, $this->bergiliran('/config.js', 6));
  }
}
