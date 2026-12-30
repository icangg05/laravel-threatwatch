<?php

namespace Threatwatch\Tests;

use Illuminate\Auth\Events\Lockout;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\DataProvider;
use Threatwatch\Models\Kunjungan;

class TahanLoginTest extends TestCase
{
  private const PESAN = 'Terlalu banyak percobaan. Coba lagi dalam 60 detik.';

  protected function setUp(): void
  {
    parent::setUp();
    $this->withoutMiddleware([ValidateCsrfToken::class]);
    $this->freezeSecond();
    $this->akun();
  }

  protected function defineRoutes($router): void
  {
    parent::defineRoutes($router);
    $masuk = fn (Request $r) => Auth::attempt($r->only('email', 'password')) ? 'masuk' : response('salah', 422);
    Route::middleware(['web', 'throttle:5,1'])->post('/login-rute', $masuk);
    Route::middleware('web')->post('/login-sendiri', function (Request $r) {
      return RateLimiter::attempt('login-sendiri', 5, fn () => Auth::attempt($r->only('email', 'password'))) ? 'masuk' : response('salah', 422);
    });
  }

  private function masuk(string $sandi, string $alamat = '/login', string $email = 'budi@contoh.go.id')
  {
    return $this->postJson($alamat, ['email' => $email, 'password' => $sandi]);
  }

  public function test_tiga_kali_salah_menunggu_60_detik(): void
  {
    Event::fake([Lockout::class]);
    foreach (range(1, 3) as $_) {
      $this->masuk('salah')->assertStatus(422);
    }

    $this->masuk('rahasia-benar')->assertStatus(429)->assertJsonPath('errors.email.0', self::PESAN);
    $this->assertGuest();
    Event::assertDispatched(Lockout::class);
    $k = Kunjungan::where('jenis', 'dibatasi')->sole();
    $this->assertSame(['budi@contoh.go.id', 'Login ditahan 60 detik'], [$k->pengguna, $k->aturan]);

    $this->travel(50)->seconds();
    $this->masuk('rahasia-benar')->assertStatus(429)->assertJsonPath('errors.email.0', 'Terlalu banyak percobaan. Coba lagi dalam 10 detik.');
    $this->travel(11)->seconds();
    $this->masuk('rahasia-benar')->assertOk();
  }

  public function test_form_biasa_kembali_dengan_pesan(): void
  {
    foreach (range(1, 3) as $_) {
      $this->masuk('salah');
    }
    $this->from('/login')->post('/login', ['email' => 'BUDI@contoh.go.id', 'password' => 'salah'])
      ->assertRedirect('/login')->assertSessionHasErrors(['email' => self::PESAN]);
  }

  public function test_nama_lain_dan_jaringan_lain_tidak_ikut_ditahan(): void
  {
    $this->akun('ani@contoh.go.id');
    foreach (range(1, 3) as $_) {
      $this->masuk('salah');
    }
    $this->masuk('rahasia-benar', email: 'ani@contoh.go.id')->assertOk();
    $this->dari('36.85.200.7')->masuk('rahasia-benar')->assertOk();
  }

  public function test_berhasil_masuk_mengulang_hitungan(): void
  {
    config(['threatwatch.aturan.gagal_login' => 10]); // yang diuji penahannya, bukan pemblokirannya
    foreach (range(1, 3) as $_) {
      $this->masuk('salah')->assertStatus(422);
      $this->masuk('salah')->assertStatus(422);
      $this->masuk('rahasia-benar')->assertOk();
    }
  }

  /** Aplikasi yang sudah menahan sendiri tidak diberi penahan kedua. */
  #[DataProvider('atur')]
  public function test_menyesuaikan_dengan_aplikasinya(string $alamat, string|bool $atur, bool $ditambah): void
  {
    config(['threatwatch.tahan_login' => $atur]);
    foreach (range(1, 3) as $_) {
      $this->masuk('salah', $alamat)->assertStatus(422);
    }
    $this->masuk('salah', $alamat)->assertStatus($ditambah ? 429 : 422);
  }

  public static function atur(): array
  {
    return [
      'belum menahan' => ['/login', 'otomatis', true],
      'throttle di rute' => ['/login-rute', 'otomatis', false],
      'RateLimiter sendiri' => ['/login-sendiri', 'otomatis', false],
      'dipaksa' => ['/login-sendiri', true, true],
      'dimatikan' => ['/login', false, false],
    ];
  }

  public function test_pemasangan_melaporkan_login_yang_belum_ditahan(): void
  {
    $folder = app_path('Http/Controllers');
    is_dir($folder) || mkdir($folder, 0755, true);
    $berkas = "$folder/LoginUji.php";
    $lapor = function (string $isi) use ($berkas) {
      file_put_contents($berkas, "<?php // $isi");

      return $this->artisan('threatwatch:install', ['--tanpa-htaccess' => true]);
    };
    try {
      $lapor('Auth::attempt($data)')->expectsOutputToContain('LoginUji.php belum menahan salah sandi')->assertSuccessful()->run();
      $lapor('RateLimiter::hit(1); Auth::attempt($data)')->expectsOutputToContain('Login sudah ditahan oleh aplikasinya sendiri')->assertSuccessful()->run();
      $lapor('RateLimiter::hit(1); $panel->login()->attemptWhen($data)')->expectsOutputToContain('Login sudah ditahan oleh aplikasinya sendiri')->assertSuccessful()->run();
    } finally {
      unlink($berkas);
      @unlink(config_path('threatwatch.php'));
    }
  }
}
