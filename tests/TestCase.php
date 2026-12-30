<?php

namespace Threatwatch\Tests;

use Illuminate\Foundation\Auth\User;
use Illuminate\Http\Request;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Route;
use Orchestra\Testbench\TestCase as Dasar;
use Threatwatch\Akun;
use Threatwatch\BotResmi;
use Threatwatch\Pengaturan;
use Threatwatch\TautanMasuk;
use Threatwatch\ThreatwatchServiceProvider;

abstract class TestCase extends Dasar
{
  protected const TAMU = '36.85.1.2';

  private string $simpanan;

  protected function setUp(): void
  {
    $this->simpanan = sys_get_temp_dir() . '/threatwatch-' . bin2hex(random_bytes(6));
    parent::setUp();

    $this->app->bind(BotResmi::class, fn () => new BotResmi(fn () => false, fn () => []));
    $this->dari(self::TAMU);
  }

  protected function tearDown(): void
  {
    parent::tearDown();
    File::deleteDirectory($this->simpanan);
  }

  protected function getPackageProviders($app): array
  {
    return [ThreatwatchServiceProvider::class];
  }

  protected function defineEnvironment($app): void
  {
    File::makeDirectory("{$this->simpanan}/framework/views", 0755, true);
    $app->useStoragePath($this->simpanan);
    $app['config']->set([
      'threatwatch.pemeriksaan.setiap_jam' => 0, // tidak menumpang permintaan tes lain
      'app.key' => 'base64:' . base64_encode(str_repeat('k', 32)),
      'view.compiled' => "{$this->simpanan}/framework/views",
      'database.default' => 'testing',
      'session.driver' => 'array',
      'cache.default' => 'array',
      'auth.timebox_duration' => 1, // tanpa ini setiap login gagal menunggu 0,2 detik
      'auth.providers.users.model' => User::class,
    ]);
    User::unguard();
  }

  protected function defineDatabaseMigrations(): void
  {
    $this->loadLaravelMigrations();
    $this->artisan('migrate')->run();
  }

  protected function defineRoutes($router): void
  {
    $keluar = function (Request $r) {
      Auth::logout();
      $r->session()->invalidate();
      $r->session()->regenerateToken();

      return 'sudah keluar';
    };
    // Seperti panel Filament: susunan middleware sendiri, tanpa grup web.
    Route::middleware(StartSession::class)->post('/panel/logout', $keluar);

    Route::middleware('web')->group(function () use ($keluar) {
      Route::post('/logout', $keluar);
      Route::get('/', fn () => 'beranda');
      Route::get('/cari', fn () => 'hasil cari');
      Route::post('/kontak', fn () => 'terkirim');
      Route::get('/login', fn () => 'form login')->name('login');
      Route::post('/login', fn (Request $r) => Auth::attempt($r->only('email', 'password')) ? 'masuk' : response('salah', 422));
    });
  }

  protected function dari(string $ip): static
  {
    return $this->withServerVariables(['REMOTE_ADDR' => $ip]);
  }

  protected function lindungi(array $lain = []): void
  {
    app(Pengaturan::class)->simpan(['mode' => 'lindungi'] + $lain);
  }

  protected function akun(string $email = 'budi@contoh.go.id'): User
  {
    return User::create(['name' => 'Budi', 'email' => $email, 'password' => Hash::make('rahasia-benar')]);
  }

  /** Masuk ke dasbor dengan akun Threatwatch; mengembalikan sandinya. */
  protected function sebagaiAdmin(): string
  {
    $sandi = Akun::buat();
    $this->post(TautanMasuk::alamat(), ['username' => Akun::USERNAME, 'password' => $sandi])->assertRedirect('/threatwatch');

    return $sandi;
  }

  protected function berkasBlokir(string $ip): string
  {
    return "{$this->simpanan}/framework/threatwatch/blokir/$ip";
  }
}
