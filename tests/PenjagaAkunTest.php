<?php

namespace Threatwatch\Tests;

use Illuminate\Auth\Events\Attempting;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Lockout;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Foundation\Auth\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use Threatwatch\Akun;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;
use Threatwatch\Pengaturan;
use Threatwatch\PenjagaAkun;
use Threatwatch\TautanMasuk;
use Threatwatch\Threatwatch;

class PenjagaAkunTest extends TestCase
{
  private const BUDI = 'budi@contoh.go.id';

  private const BARU = '36.85.77.1';

  protected function setUp(): void
  {
    parent::setUp();
    $this->withoutMiddleware([ValidateCsrfToken::class]);
    $this->akun();
  }

  protected function defineRoutes($router): void
  {
    parent::defineRoutes($router);
    // Aplikasi yang memeriksa sandi lewat validate() dan mengumumkan sendiri percobaannya.
    Route::middleware('web')->post('/login-validate', function (Request $r) {
      event(new Attempting('web', $r->only('email', 'password'), false));
      if (Auth::validate($r->only('email', 'password'))) {
        return 'sandi benar';
      }
      event(new Failed('web', Auth::getLastAttempted(), $r->only('email')));

      return response('salah', 422);
    });
    Route::middleware('web')->post('/masuk-langsung', fn (Request $r) => Auth::login(User::where('email', $r->input('email'))->sole()));
  }

  private function masuk(string $ip, string $sandi = 'rahasia-benar', string $email = self::BUDI, string $alamat = '/login')
  {
    $this->app['auth']->forgetGuards();
    $this->flushSession();

    return $this->dari($ip)->postJson($alamat, ['email' => $email, 'password' => $sandi]);
  }

  /** Tebakan ke satu nama, masing-masing dari IP yang berbeda. */
  private function tebak(int $kali = 10, string $email = self::BUDI, int $jaringan = 250): void
  {
    foreach (range(0, $kali - 1) as $ke) {
      $this->masuk('36.90.1.' . ($ke % $jaringan + 1), "tebakan-$ke", $email)->assertStatus(422);
    }
  }

  private function ditahan(string $ip = self::BARU, string $email = self::BUDI): void
  {
    $this->masuk($ip, email: $email)->assertStatus(429)->assertJsonPath('errors.email.0', PenjagaAkun::PESAN);
    $this->assertGuest();
  }

  public function test_ditolak_sebelum_sandinya_diperiksa(): void
  {
    $this->tebak(9);
    $this->masuk(self::BARU, 'salah')->assertStatus(422);
    Event::fake([Lockout::class]);
    $this->ditahan('36.85.77.2');
    Event::assertDispatched(Lockout::class);

    $k = Kunjungan::where('jenis', 'dibatasi')->sole();
    $this->assertSame([self::BUDI, 'Akun ditebak dari banyak IP', 429], [$k->pengguna, $k->aturan, $k->status]);
    $this->assertSame([10, 0], [Kunjungan::where('jenis', 'login_gagal')->count(), Blokir::count()], 'yang ditolak tidak dihitung dan tidak menghukum IP-nya');
  }

  public function test_form_biasa_kembali_dengan_pesan(): void
  {
    $this->tebak();
    $this->flushSession();
    $this->dari(self::BARU)->from('/login')->post('/login', ['email' => self::BUDI, 'password' => 'rahasia-benar'])
      ->assertRedirect('/login')->assertSessionHasErrors(['email' => PenjagaAkun::PESAN]);
  }

  public function test_di_bawah_batas_tidak_ditahan(): void
  {
    config(['threatwatch.tahan_login' => false, 'threatwatch.aturan.gagal_login' => 50]);
    $this->tebak(9);
    $this->masuk(self::BARU)->assertOk();
    $this->tebak(12, 'ani@contoh.go.id', jaringan: 4);
    $this->masuk(self::BARU, 'salah', 'ani@contoh.go.id')->assertStatus(422);
  }

  public function test_satu_jaringan_ipv6_dihitung_sekali(): void
  {
    config(['threatwatch.tahan_login' => false, 'threatwatch.aturan.gagal_login' => 50]);
    foreach (range(1, 12) as $ke) {
      $this->masuk("2404:c0:1:2::$ke", 'salah')->assertStatus(422);
    }
    $this->masuk(self::BARU)->assertOk();
  }

  public function test_penulisan_nama_yang_berbeda_dihitung_bersama(): void
  {
    foreach (['budi@contoh.go.id', 'BUDI@contoh.go.id', ' Budi@Contoh.go.id '] as $ke => $email) {
      foreach (range(1, 4) as $n) {
        $ke * 4 + $n <= 10 && $this->masuk("36.90.$ke.$n", 'salah', $email)->assertStatus(422);
      }
    }
    $this->ditahan(email: 'bUDI@contoh.go.id');
  }

  public function test_perangkat_yang_dikenal(): void
  {
    $kuki = $this->masuk('36.85.9.9')->assertOk()->getCookie(PenjagaAkun::KUKI);
    $this->assertNotNull($kuki);
    $this->assertTrue($kuki->isHttpOnly());
    $this->assertEqualsWithDelta(now()->addDays(180)->getTimestamp(), $kuki->getExpiresTime(), 60);
    $this->assertStringNotContainsString('budi', $kuki->getValue());

    $this->akun('ani@contoh.go.id');
    $punyaAni = $this->masuk('36.85.9.8', email: 'ani@contoh.go.id')->assertOk()->getCookie(PenjagaAkun::KUKI)->getValue();

    $this->tebak();
    $this->ditahan();
    foreach (['milik akun lain' => $punyaAni, 'karangan' => sha1('budi@contoh.go.id'), 'rusak' => '....'] as $isi) {
      $this->withCredentials()->withCookie(PenjagaAkun::KUKI, $isi);
      $this->ditahan();
    }
    // Tanpa enkripsi dari aplikasinya, isinya tidak terbaca.
    $this->defaultCookies = [];
    $this->withCredentials()->withUnencryptedCookie(PenjagaAkun::KUKI, $kuki->getValue());
    $this->ditahan();
    $this->unencryptedCookies = [];

    $this->withCredentials()->withCookie(PenjagaAkun::KUKI, $kuki->getValue());
    $this->masuk('36.85.77.3', 'salah')->assertStatus(422); // tetap diperiksa sandinya
    $this->masuk('36.85.77.3')->assertOk();
  }

  /** Tanpa event Attempting (login lewat SSO, atau akun yang baru mendaftar): dikenali dari email akunnya. */
  public function test_perangkat_yang_masuk_tanpa_sandi(): void
  {
    $kuki = $this->masuk('36.85.9.9', alamat: '/masuk-langsung')->assertOk()->getCookie(PenjagaAkun::KUKI);
    $this->tebak();
    $this->ditahan();
    $this->withCredentials()->withCookie(PenjagaAkun::KUKI, $kuki->getValue());
    $this->masuk(self::BARU)->assertOk();
  }

  public function test_satu_perangkat_mengingat_beberapa_akun(): void
  {
    $isi = '';
    foreach (range(1, 9) as $ke) {
      $this->akun("orang$ke@contoh.go.id");
      $this->withCredentials()->withCookie(PenjagaAkun::KUKI, $isi);
      $isi = $this->masuk(self::BARU, email: "orang$ke@contoh.go.id")->assertOk()->getCookie(PenjagaAkun::KUKI)->getValue();
    }
    $this->assertCount(8, explode('.', $isi));
    $this->withCredentials()->withCookie(PenjagaAkun::KUKI, $isi);
    $this->tebak(email: 'orang2@contoh.go.id');
    $this->masuk('36.85.77.4', email: 'orang2@contoh.go.id')->assertOk();
  }

  public function test_jaringan_yang_dikenal_dan_daftar_putih(): void
  {
    $this->masuk('36.85.9.9')->assertOk();
    app(Pengaturan::class)->simpan(['daftar_putih' => ['36.85.9.7']]);
    $this->tebak();
    $this->ditahan('36.85.9.8');
    $this->masuk('36.85.9.9')->assertOk();
    $this->masuk('36.85.9.7')->assertOk();
  }

  public function test_masuk_ke_dasbor_dulu_membuka_jaringannya(): void
  {
    $sandi = Akun::buat();
    $this->tebak();
    $this->ditahan();
    $this->post(TautanMasuk::alamat(), ['username' => Akun::USERNAME, 'password' => $sandi])->assertRedirect('/threatwatch');
    $this->masuk(self::BARU)->assertOk();
  }

  public function test_dasbor_tidak_ikut_ditahan(): void
  {
    $sandi = Akun::buat();
    foreach (range(1, 11) as $ke) {
      $this->flushSession();
      $this->dari("36.90.2.$ke")->post(TautanMasuk::alamat(), ['username' => Akun::USERNAME, 'password' => 'salah']);
    }
    $this->assertSame(11, Kunjungan::where('jenis', 'login_gagal')->where('pengguna', Akun::USERNAME)->count());
    $this->flushSession();
    $this->dari(self::BARU)->post(TautanMasuk::alamat(), ['username' => Akun::USERNAME, 'password' => $sandi])->assertRedirect('/threatwatch');
  }

  public function test_jawabannya_sama_untuk_nama_yang_tidak_ada(): void
  {
    $this->tebak();
    $this->tebak(email: 'tidakada@contoh.go.id');
    $ada = $this->masuk(self::BARU, 'salah');
    $tidakAda = $this->masuk(self::BARU, 'salah', 'tidakada@contoh.go.id');
    $this->assertSame([429, 429], [$ada->status(), $tidakAda->status()]);
    $this->assertSame($ada->getContent(), $tidakAda->getContent());
  }

  public function test_lepas_sendiri_setelah_satu_jam(): void
  {
    $this->tebak();
    $this->travel(30)->minutes();
    foreach (range(1, 12) as $ke) {
      $this->ditahan("36.85.78.$ke"); // yang ditolak tidak memperpanjang
    }
    $this->travel(31)->minutes();
    $this->masuk(self::BARU)->assertOk();
  }

  public function test_yang_diblokir_sejak_kejadian_pertama_tetap_diblokir(): void
  {
    $this->lindungi(['luar_negeri' => true]);
    $this->tebak();
    $this->withHeaders(['CF-IPCountry' => 'T1']);
    $this->masuk('185.220.101.7')->assertForbidden();
    $this->assertSame('Gagal login dari luar negeri', Blokir::where('ip', '185.220.101.7')->sole()->alasan);
    $this->assertSame(['dibatasi', 403], [($k = Kunjungan::where('ip', '185.220.101.7')->sole())->jenis, $k->status]);
    $this->flushHeaders();

    $gagal = fn (string $nama) => collect(range(1, 10))->each(fn ($ke) => Kunjungan::create(['waktu' => now(), 'ip' => "36.91.1.$ke", 'jaring' => "36.91.1.$ke",
      'metode' => 'POST', 'alamat' => '/login', 'status' => 422, 'jenis' => 'login_gagal', 'aturan' => 'Akun tidak ada', 'pengguna' => $nama]));
    foreach (['admin@contoh.go.id' => '36.85.77.5', 'root' => '36.85.77.6'] as $nama => $ip) {
      $gagal($nama);
      $this->masuk($ip, email: $nama)->assertForbidden();
      $this->assertStringContainsString('Coba login nama terlarang', Blokir::where('ip', $ip)->sole()->alasan);
    }

    // Nama terlarang yang memang ada akunnya hanya ditahan.
    foreach (['webmaster@contoh.go.id' => '36.85.77.7', 'test' => '36.85.77.8'] as $nama => $ip) {
      $this->akun($nama);
      $gagal($nama);
      $this->ditahan($ip, $nama);
      $this->assertFalse(Blokir::where('ip', $ip)->exists());
    }
  }

  public function test_pembatasan_lain_tidak_dianggap_login_yang_ditahan(): void
  {
    $this->lindungi(['luar_negeri' => true, 'permintaan_per_menit' => 2]);
    $this->withHeaders(['CF-IPCountry' => 'US'])->dari('45.1.1.1');
    $this->get('/');
    $this->get('/');
    $this->get('/')->assertStatus(429);
    $this->assertSame([1, 0], [Kunjungan::where('jenis', 'dibatasi')->count(), Blokir::count()]);
  }

  public function test_login_yang_memakai_validate(): void
  {
    foreach (range(1, 10) as $ke) {
      $this->masuk("36.90.3.$ke", 'salah', alamat: '/login-validate')->assertStatus(422);
    }
    $this->masuk(self::BARU, alamat: '/login-validate')->assertStatus(429)->assertJsonPath('errors.email.0', PenjagaAkun::PESAN);
  }

  #[DataProvider('atur')]
  public function test_tidak_bergantung_pada_penahan_60_detik(string|bool $atur): void
  {
    config(['threatwatch.tahan_login' => $atur]);
    $this->tebak();
    $this->ditahan();
  }

  public static function atur(): array
  {
    return ['otomatis' => ['otomatis'], 'selalu' => [true], 'tidak pernah' => [false]];
  }

  public function test_bisa_diatur_dan_dimatikan_lewat_config(): void
  {
    config(['threatwatch.jaga_akun' => 0]);
    $this->tebak(15);
    $this->masuk(self::BARU)->assertOk();
    config(['threatwatch.jaga_akun' => 16]);
    $this->masuk('36.85.77.2')->assertOk();
    config(['threatwatch.jaga_akun' => 15]);
    $this->ditahan('36.85.77.9');
  }

  public function test_config_tanpa_angkanya_tetap_dijaga(): void
  {
    config(['threatwatch' => array_diff_key(config('threatwatch'), ['jaga_akun' => 1])]); // config:cache dari versi sebelumnya
    $this->tebak(9);
    $this->masuk(self::BARU, 'salah')->assertStatus(422);
    $this->ditahan('36.85.77.2');
  }

  public function test_gangguan_database_tidak_menutup_login(): void
  {
    $this->tebak();
    Schema::drop('threatwatch_kunjungan');
    $this->masuk(self::BARU)->assertOk();
  }

  /** Versi 1.5.19 menyimpan angkanya dari dasbor. Sesudah isiannya hilang, nilai itu tidak boleh diam-diam tetap berlaku. */
  public function test_nilai_dari_isian_lama_tidak_berlaku(): void
  {
    DB::table('threatwatch_pengaturan')->insert(['kunci' => 'gagal_akun', 'nilai' => '0']);
    Threatwatch::siapkan();
    File::put(Threatwatch::folder('pengaturan.json'), '{"gagal_akun":0,"gagal_login":7}');
    $aturan = $this->app->make(Pengaturan::class);
    $this->assertSame([7, false], [$aturan->ambil('gagal_login'), array_key_exists('gagal_akun', $aturan->semua())]);
    $this->tebak();
    $this->ditahan();
  }

  public function test_pengaturan_hanya_punya_satu_batas_login(): void
  {
    $this->sebagaiAdmin();
    $this->get('/threatwatch/pengaturan')->assertSee('name="gagal_login"', false)->assertDontSee('gagal_akun')->assertSee('Akun yang ditebak dari banyak IP dilindungi otomatis.');
    $this->post('/threatwatch/pengaturan', ['mode' => 'pantau', 'serangan' => 3, 'lama_blokir' => 172800, 'banyak_404' => 30, 'permintaan_per_menit' => 240,
      'gagal_login' => 3, 'gagal_akun' => 0, 'lama_blokir_login' => 3600, 'lama_blokir_link' => 86400, 'lama_blokir_luar' => 86400, 'lama_ingat' => 604800])
      ->assertSessionHasNoErrors();
    $this->assertSame(['3'], DB::table('threatwatch_pengaturan')->whereIn('kunci', ['gagal_login', 'gagal_akun'])->pluck('nilai')->all());
  }

  public function test_jaringan_tor_disebut_di_dasbor(): void
  {
    $this->dari('185.220.101.7')->withHeaders(['CF-IPCountry' => 'T1'])->postJson('/login', ['email' => self::BUDI, 'password' => 'salah']);
    $this->flushHeaders();
    $this->dari(self::TAMU)->sebagaiAdmin();
    app(\Threatwatch\DaftarBlokir::class)->blokir('185.220.101.7', 3600, 'Uji', 'manual');
    $this->get('/threatwatch')->assertSee('<span class="satu">Jaringan Tor</span>', false)->assertSee('title="Jaringan Tor">Tor</span>', false);
    $this->get('/threatwatch/blokir?cari=tor')->assertSee('185.220.101.7');
    $this->get('/threatwatch/bendera/T1')->assertNotFound();
    $this->get('/threatwatch/pengaturan')->assertDontSee('value="T1"', false);
  }
}
