<?php

namespace Threatwatch\Tests;

use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Threatwatch\Akun;
use Threatwatch\Models\Admin;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;

class MasukTest extends TestCase
{
  protected function setUp(): void
  {
    parent::setUp();
    $this->withoutMiddleware([ValidateCsrfToken::class]);
  }

  private function masuk(string $sandi, string $username = Akun::USERNAME)
  {
    return $this->post('/threatwatch/masuk', ['username' => $username, 'password' => $sandi]);
  }

  public function test_akun_dibuat_sekali_dengan_sandi_acak(): void
  {
    $this->get('/threatwatch/masuk')->assertOk()->assertSee('threatwatch:install');
    $sandi = Akun::buat();
    $this->assertMatchesRegularExpression('/^[A-Za-z0-9]{20}$/', $sandi);
    $this->assertNull(Akun::buat());
    $this->assertStringNotContainsString($sandi, Admin::sole()->password);
    $this->get('/threatwatch/masuk')->assertOk()->assertDontSee('threatwatch:install');
  }

  public function test_masuk_dan_keluar_tanpa_menyentuh_login_aplikasi(): void
  {
    Event::fake([Login::class, Failed::class]);
    $this->actingAs($budi = $this->akun());
    $sandi = Akun::buat();

    $this->masuk('salah')->assertRedirect()->assertSessionHasErrors('username');
    $this->get('/threatwatch')->assertRedirect('/threatwatch/masuk');
    $this->masuk($sandi)->assertRedirect('/threatwatch');
    $this->get('/threatwatch')->assertOk()->assertSee('masih sandi awal');
    $this->get('/threatwatch/masuk')->assertRedirect('/threatwatch');
    $this->assertTrue(Auth::user()->is($budi));

    $this->post('/threatwatch/keluar')->assertRedirect('/threatwatch/masuk');
    $this->get('/threatwatch')->assertRedirect('/threatwatch/masuk');
    $this->assertTrue(Auth::user()->is($budi));

    Event::assertNotDispatched(Login::class);
    Event::assertNotDispatched(Failed::class);
    $this->assertSame(['login_gagal', 'login_berhasil'], Kunjungan::whereNotNull('jenis')->orderBy('id')->pluck('jenis')->all());
    $this->assertStringNotContainsString($sandi, Kunjungan::all()->toJson());
  }

  public function test_tiga_kali_salah_menahan_login_satu_menit(): void
  {
    $sandi = Akun::buat();
    foreach (range(1, 3) as $_) {
      $this->masuk('salah');
    }
    $this->masuk($sandi)->assertSessionHasErrors('username');
    $this->get('/threatwatch')->assertRedirect('/threatwatch/masuk');
    $this->travel(61)->seconds();
    $this->masuk($sandi)->assertRedirect('/threatwatch');
  }

  public function test_salah_ketik_admin_tidak_langsung_diblokir_tetapi_sepuluh_kali_diblokir(): void
  {
    Akun::buat();
    $this->masuk('salah', 'admin');
    $this->assertSame(0, Blokir::count());
    foreach (range(1, 9) as $_) {
      $this->travel(61)->seconds();
      $this->masuk('salah', 'admin');
    }
    $this->assertSame('Salah sandi 10 kali dalam 1 jam', Blokir::sole()->alasan);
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
    $this->get('/threatwatch')->assertOk()->assertDontSee('masih sandi awal');

    $this->withSession(['threatwatch_admin' => $perangkatLain])->get('/threatwatch')->assertRedirect('/threatwatch/masuk');
    $this->masuk($lama)->assertSessionHasErrors('username');
    $this->masuk($baru)->assertRedirect('/threatwatch');
  }

  public function test_lupa_sandi_lewat_artisan(): void
  {
    $this->artisan('threatwatch:password')->assertFailed();
    $lama = $this->sebagaiAdmin();
    $this->artisan('threatwatch:password')->expectsOutputToContain(Akun::USERNAME)->assertSuccessful();
    $this->get('/threatwatch')->assertRedirect('/threatwatch/masuk');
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
    $this->get('/threatwatch/masuk')->assertSee('"tema":"ikut"', false)->assertSee('hs_theme');
    config(['threatwatch.tampilan.tema' => 'terang']);
    $this->get('/threatwatch/masuk')->assertSee('"tema":"terang"', false);
  }
}
