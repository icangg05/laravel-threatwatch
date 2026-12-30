<?php

namespace Threatwatch\Tests;

use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Threatwatch\Akun;
use Threatwatch\Models\Admin;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;
use Threatwatch\TautanMasuk;
use Threatwatch\Threatwatch;

class MasukTest extends TestCase
{
  protected function setUp(): void
  {
    parent::setUp();
    $this->withoutMiddleware([ValidateCsrfToken::class]);
  }

  private function masuk(string $sandi, string $username = Akun::USERNAME)
  {
    return $this->post(TautanMasuk::alamat(), ['username' => $username, 'password' => $sandi]);
  }

  public function test_logo_dan_ikon_tab_milik_threatwatch_kecuali_diganti(): void
  {
    $logo = \Threatwatch\Tampilan::logo();
    $this->assertNotFalse(simplexml_load_string(base64_decode(explode(',', $logo)[1])));
    $this->get(TautanMasuk::alamat())->assertOk()->assertSee('<link rel="icon" type="image/svg+xml" href="' . $logo . '">', false)->assertSee('<img src="' . $logo . '"', false);
    config(['threatwatch.tampilan.logo' => '/img/lain.svg']);
    $this->get(TautanMasuk::alamat())->assertSee('<img src="/img/lain.svg"', false);
  }

  public function test_akun_dibuat_sekali_dengan_sandi_acak(): void
  {
    $sandi = Akun::buat();
    $this->assertMatchesRegularExpression('/^[A-Za-z0-9]{20}$/', $sandi);
    $this->assertNull(Akun::buat());
    $this->assertStringNotContainsString($sandi, Admin::sole()->password);
  }

  public function test_masuk_dan_keluar_tanpa_menyentuh_login_aplikasi(): void
  {
    Event::fake([Login::class, Failed::class]);
    $this->actingAs($budi = $this->akun());
    $sandi = Akun::buat();

    $this->masuk('salah')->assertRedirect()->assertSessionHasErrors('username');
    $this->get('/threatwatch')->assertNotFound();
    $this->masuk($sandi)->assertRedirect('/threatwatch');
    $this->get('/threatwatch')->assertOk()->assertSee('Dibuat acak oleh sistem');
    $this->get(TautanMasuk::alamat())->assertRedirect('/threatwatch');
    $this->assertTrue(Auth::user()->is($budi));

    $this->post('/threatwatch/keluar')->assertRedirect(TautanMasuk::alamat());
    $this->get('/threatwatch')->assertNotFound();
    $this->assertTrue(Auth::user()->is($budi));

    Event::assertNotDispatched(Login::class);
    Event::assertNotDispatched(Failed::class);
    $this->assertSame(['login_gagal', 'login_berhasil'], Kunjungan::whereNotIn('jenis', ['tidak_ada'])->orderBy('id')->pluck('jenis')->all());
    $this->assertStringNotContainsString($sandi, Kunjungan::all()->toJson());
  }

  public function test_keluar_dari_aplikasi_tidak_mengeluarkan_dari_dasbor(): void
  {
    $budi = $this->akun();
    $tersimpan = fn () => str_contains(session()->getHandler()->read(session()->getId()), 'threatwatch_admin');
    $this->sebagaiAdmin();
    foreach (['/logout', '/panel/logout'] as $alamat) {
      $this->actingAs($budi)->withSession(['keranjang' => 'isi'])->get('/threatwatch')->assertOk()->assertSessionHas('keranjang');
      $lama = session()->getId();
      $this->post($alamat)->assertOk()->assertSessionMissing('keranjang');
      $this->assertGuest();
      $this->assertNotSame($lama, session()->getId());
      $this->assertTrue($tersimpan(), $alamat);
      $this->get('/threatwatch')->assertOk();
    }

    $this->post('/threatwatch/keluar')->assertRedirect(TautanMasuk::alamat());
    $this->assertFalse($tersimpan());
    $this->actingAs($budi)->post('/logout')->assertOk();
    $this->get('/threatwatch')->assertNotFound();
  }

  public function test_tiga_kali_salah_menahan_login_satu_menit(): void
  {
    $sandi = Akun::buat();
    foreach (range(1, 3) as $_) {
      $this->masuk('salah');
    }
    $this->masuk($sandi)->assertSessionHasErrors('username');
    $this->get('/threatwatch')->assertNotFound();
    $this->travel(61)->seconds();
    $this->masuk($sandi)->assertRedirect('/threatwatch');
  }

  public function test_nama_terlarang_langsung_diblokir_juga_saat_login_sedang_ditahan(): void
  {
    Akun::buat();
    foreach (range(1, 3) as $_) {
      $this->masuk('salah');
    }
    $this->masuk('salah')->assertSessionHasErrors('username');
    $this->assertSame(0, Blokir::count());
    $this->masuk('salah', 'Admin')->assertForbidden()->assertSee('Akses dibatasi');
    $this->assertSame('Coba login nama terlarang: admin', Blokir::sole()->alasan);
    $this->get(TautanMasuk::alamat())->assertForbidden();
  }

  public function test_nama_terlarang_yang_ada_akunnya_hanya_dihitung_sebagai_salah_sandi(): void
  {
    Akun::buat();
    Admin::query()->update(['username' => 'admin']);
    $this->masuk('salah', 'admin')->assertRedirect()->assertSessionHasErrors('username');
    // Pemegang link ini yang menulis emailnya di aplikasi hanya salah tempat.
    $this->masuk('salah', 'superadmin@contoh.go.id')->assertRedirect()->assertSessionHasErrors('username');
    $this->assertSame(0, Blokir::count());
    $this->masuk('salah', 'root')->assertForbidden();
    $this->assertSame('Coba login nama terlarang: root', Blokir::sole()->alasan);
  }

  public function test_enam_kali_salah_diblokir(): void
  {
    Akun::buat();
    foreach (range(1, 5) as $_) {
      $this->masuk('salah')->assertRedirect();
      $this->travel(61)->seconds();
    }
    $this->masuk('salah')->assertForbidden();
    $this->assertSame('Salah sandi 6 kali dalam 1 jam', Blokir::sole()->alasan);
  }

  public function test_ganti_sandi_mengeluarkan_perangkat_lain(): void
  {
    $lama = $this->sebagaiAdmin();
    $baru = 'sandi-baru-yang-panjang';
    $kirim = fn (array $isi) => $this->post('/threatwatch/sandi', $isi + ['sandi_sekarang' => $lama, 'sandi_baru' => $baru, 'sandi_baru_confirmation' => $baru]);
    $kirim(['sandi_sekarang' => 'salah'])->assertSessionHasErrors('sandi_sekarang');
    $kirim(['sandi_baru' => 'pendek', 'sandi_baru_confirmation' => 'pendek'])->assertSessionHasErrors('sandi_baru');
    $kirim(['sandi_baru_confirmation' => 'beda-beda-beda-beda'])->assertSessionHasErrors('sandi_baru');

    $perangkatLain = session('threatwatch_admin');
    $kirim([])->assertSessionHasNoErrors();
    $this->get('/threatwatch')->assertOk()->assertSee('Memakai sandi buatan Anda');

    $this->withSession(['threatwatch_admin' => $perangkatLain])->get('/threatwatch')->assertNotFound();
    $this->masuk($lama)->assertSessionHasErrors('username');
    $this->masuk($baru)->assertRedirect('/threatwatch');
  }

  public function test_keluarkan_semua_perangkat_lain(): void
  {
    $this->post('/threatwatch/keluarkan-lain')->assertNotFound();
    $sandi = Akun::buat();
    $diingat = $this->diingat($sandi)->getValue();
    $ini = $this->diingat($sandi);
    $biasa = session('threatwatch_admin');
    $this->travel(10)->days();
    $this->get('/threatwatch/pengaturan')->assertOk()->assertSee('data-dialog="dialog-perangkat"', false)->assertSee('action="' . route('threatwatch.keluarkan-lain') . '"', false);

    $this->withCookie('threatwatch_ingat', $ini->getValue())->from('/threatwatch/pengaturan')->post('/threatwatch/keluarkan-lain')
      ->assertRedirect('/threatwatch/pengaturan')->assertSessionHas('threatwatch', 'Semua perangkat lain sudah dikeluarkan. Perangkat ini tetap masuk.');
    $this->get('/threatwatch')->assertOk();
    $this->assertCount(1, json_decode(DB::table('threatwatch_pengaturan')->where('kunci', 'ingatan')->value('nilai'), true), 'yang lain dilupakan, bukan hanya ditolak');

    $this->flushSession();
    $this->withCookie('threatwatch_ingat', '')->withSession(['threatwatch_admin' => $biasa])->get('/threatwatch')->assertNotFound();
    foreach ([$diingat => 404, $ini->getValue() => 200] as $token => $status) {
      $this->flushSession();
      $this->withCookie('threatwatch_ingat', $token)->get('/threatwatch')->assertStatus($status);
    }
    $this->flushSession();
    $this->travel(21)->days();
    $this->get('/threatwatch')->assertNotFound(); // 30 hari sejak login dengan sandi, bukan sejak tombolnya ditekan
    $this->masuk($sandi)->assertRedirect('/threatwatch');
  }

  public function test_perangkat_yang_tidak_diingat_tidak_menjadi_diingat(): void
  {
    $this->sebagaiAdmin();
    $this->post('/threatwatch/keluarkan-lain')->assertCookieMissing('threatwatch_ingat');
    $this->get('/threatwatch')->assertOk();
    $this->assertSame('{}', DB::table('threatwatch_pengaturan')->where('kunci', 'ingatan')->value('nilai'));
  }

  /** Session dan "Ingat saya" dari versi sebelumnya menyimpan sidik sandinya saja. */
  public function test_pembaruan_tidak_mengeluarkan_siapa_pun(): void
  {
    $this->sebagaiAdmin();
    $this->assertSame(['id' => Admin::sole()->id, 'sidik' => hash('sha256', Admin::sole()->password)], session('threatwatch_admin'));
  }

  /** Masuk dengan "Ingat saya"; mengembalikan cookie-nya. */
  private function diingat(string $sandi): \Symfony\Component\HttpFoundation\Cookie
  {
    $jawab = $this->post(TautanMasuk::alamat(), ['username' => Akun::USERNAME, 'password' => $sandi, 'ingat' => '1'])->assertRedirect('/threatwatch');

    return $jawab->getCookie('threatwatch_ingat');
  }

  public function test_ingat_saya_membuka_dasbor_setelah_session_habis(): void
  {
    $sandi = Akun::buat();
    $this->get(TautanMasuk::alamat())->assertSee('>Ingat saya</label>', false)->assertDontSee('name="ingat" value="1" checked', false);
    $this->masuk($sandi)->assertCookieMissing('threatwatch_ingat');
    $this->flushSession();

    $c = $this->diingat($sandi);
    $this->assertSame(['/threatwatch', null, true, 'lax'], [$c->getPath(), $c->getDomain(), $c->isHttpOnly(), $c->getSameSite()], 'hanya untuk alamat dasbor');
    $this->assertEqualsWithDelta(now()->addDays(30)->getTimestamp(), $c->getExpiresTime(), 5);
    $this->assertStringNotContainsString($c->getValue(), DB::table('threatwatch_pengaturan')->pluck('nilai')->implode(''), 'yang disimpan hanya sidiknya');

    $this->flushSession();
    $this->get('/threatwatch')->assertNotFound();
    $this->withCookie('threatwatch_ingat', $c->getValue());
    $lama = session()->getId();
    $this->get('/threatwatch')->assertOk();
    $this->assertNotSame($lama, session()->getId());
    $this->flushSession();
    $this->get(TautanMasuk::alamat())->assertRedirect('/threatwatch');
    $this->assertSame(2, Kunjungan::where('jenis', 'login_berhasil')->count(), 'dilanjutkan, bukan login baru');

    $this->flushSession();
    $this->travel(30)->days();
    $this->get('/threatwatch')->assertNotFound();
  }

  public function test_ingat_saya_mengikuti_lama_di_pengaturan(): void
  {
    $c = $this->diingat(Akun::buat());
    app(\Threatwatch\Pengaturan::class)->simpan(['lama_ingat' => 86400]);
    $this->withCookie('threatwatch_ingat', $c->getValue());
    $this->flushSession();
    $this->get('/threatwatch')->assertOk();
    $this->flushSession();
    $this->travel(25)->hours();
    $this->get('/threatwatch')->assertNotFound();
    $this->get(TautanMasuk::alamat())->assertOk()->assertSee('>Ingat saya</label>', false);
  }

  public function test_keluar_hanya_melupakan_perangkat_itu(): void
  {
    $sandi = Akun::buat();
    $ponsel = $this->diingat($sandi)->getValue();
    $laptop = $this->diingat($sandi)->getValue();

    $this->withCookie('threatwatch_ingat', $ponsel)->post('/threatwatch/keluar')->assertCookieExpired('threatwatch_ingat');
    $this->get('/threatwatch')->assertNotFound();
    $this->withCookie('threatwatch_ingat', $laptop)->get('/threatwatch')->assertOk();
    $this->flushSession();
    $this->withCookie('threatwatch_ingat', 'karangan')->get('/threatwatch')->assertNotFound();
  }

  public function test_ganti_sandi_melupakan_perangkat_lain(): void
  {
    $sandi = Akun::buat();
    $lain = $this->diingat($sandi)->getValue();
    $ini = $this->diingat($sandi)->getValue();
    $baru = 'sandi-baru-yang-panjang';
    $c = $this->withCookie('threatwatch_ingat', $ini)->post('/threatwatch/sandi', ['sandi_sekarang' => $sandi, 'sandi_baru' => $baru, 'sandi_baru_confirmation' => $baru])
      ->assertSessionHasNoErrors()->getCookie('threatwatch_ingat');

    foreach ([$lain => 404, $ini => 404, $c->getValue() => 200] as $token => $status) {
      $this->flushSession();
      $this->withCookie('threatwatch_ingat', $token)->get('/threatwatch')->assertStatus($status);
    }
    $this->artisan('threatwatch:password')->assertSuccessful()->run();
    $this->flushSession();
    $this->get('/threatwatch')->assertNotFound();
  }

  public function test_halaman_login_hanya_terbuka_dengan_tokennya(): void
  {
    $link = TautanMasuk::alamat();
    $this->assertMatchesRegularExpression('~/threatwatch/[A-Za-z0-9]{24}$~', $link);
    $this->assertSame([$link, $link], [TautanMasuk::alamat(), Threatwatch::tautanMasuk()], 'tidak berganti sendiri');

    $sandi = Akun::buat();
    $isi = ['username' => Akun::USERNAME, 'password' => $sandi];
    $this->get($link)->assertOk()->assertSee('Masuk ke dasbor')->assertHeader('Cache-Control', 'no-store, private');
    foreach (['', '/masuk', '/' . str_repeat('a', 24), '/' . substr($link, -23), '/' . strtolower(substr($link, -24))] as $lain) {
      $this->get("/threatwatch$lain")->assertNotFound()->assertDontSee('Masuk ke dasbor')->assertDontSee(substr($link, -24));
    }
    $this->post('/threatwatch/' . str_repeat('a', 24), $isi)->assertNotFound();
    $this->get('/threatwatch')->assertNotFound();

    $this->post($link, ['password' => 'salah'] + $isi)->assertSessionHasErrors('username');
    $this->post($link, $isi)->assertRedirect('/threatwatch');
    $this->assertSame(['/threatwatch/***'], Kunjungan::whereIn('jenis', ['login_gagal', 'login_berhasil'])->distinct()->pluck('alamat')->all(), 'tokennya tidak ikut dicatat');
  }

  public function test_link_login_diganti_dari_pengaturan_dan_artisan(): void
  {
    $this->post('/threatwatch/link')->assertNotFound();
    $this->sebagaiAdmin();
    $lama = TautanMasuk::alamat();
    $this->get('/threatwatch/pengaturan')->assertOk()->assertSee($lama);

    $this->from('/threatwatch/pengaturan')->post('/threatwatch/link')->assertRedirect('/threatwatch/pengaturan')->assertSessionHas('threatwatch');
    $baru = TautanMasuk::alamat();
    $this->assertNotSame($lama, $baru);
    $this->get('/threatwatch/pengaturan')->assertOk()->assertSee($baru)->assertDontSee($lama);
    $this->get($lama)->assertNotFound();

    $this->artisan('threatwatch:link')->expectsOutputToContain($baru)->assertSuccessful()->run();
    $this->artisan('threatwatch:link', ['--baru' => true])->doesntExpectOutputToContain($baru)->assertSuccessful()->run();
    $this->post('/threatwatch/keluar')->assertRedirect(TautanMasuk::alamat());
    $this->get($baru)->assertNotFound();
  }

  public function test_pemasangan_menampilkan_username_sandi_dan_link(): void
  {
    $pasang = fn () => $this->artisan('threatwatch:install', ['--tanpa-htaccess' => true]);
    try {
      $pasang()->expectsOutputToContain('Username    : ' . Akun::USERNAME)->expectsOutputToContain('Kata sandi  : ')->expectsOutputToContain('/threatwatch/')->assertSuccessful()->run();
      $link = TautanMasuk::alamat();
      $pasang()->expectsOutputToContain('Akun dasbor sudah ada')->expectsOutputToContain($link)->assertSuccessful()->run();
    } finally {
      @unlink(config_path('threatwatch.php'));
    }
  }

  public function test_lupa_sandi_lewat_artisan(): void
  {
    $this->artisan('threatwatch:password')->assertFailed();
    $lama = $this->sebagaiAdmin();
    $this->artisan('threatwatch:password')->expectsOutputToContain(Akun::USERNAME)->assertSuccessful();
    $this->get('/threatwatch')->assertNotFound();
    $this->masuk($lama)->assertSessionHasErrors('username');
  }

  public function test_serangan_ke_halaman_masuk_tertangkap(): void
  {
    $this->lindungi();
    Akun::buat();
    $this->masuk('x', "admin' OR '1'='1")->assertForbidden();
    $this->assertSame('serangan', Kunjungan::sole()->jenis);
  }

  public function test_tema(): void
  {
    $this->get(TautanMasuk::alamat())->assertSee('"tema":"ikut"', false)->assertSee('hs_theme');
    config(['threatwatch.tampilan.tema' => 'terang']);
    $this->get(TautanMasuk::alamat())->assertSee('"tema":"terang"', false);
  }
}
