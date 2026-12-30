<?php

namespace Threatwatch\Tests;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Threatwatch\Akun;
use Threatwatch\Models\Kunjungan;
use Threatwatch\TautanMasuk;

/** Admin aplikasi dan admin Threatwatch di satu peramban: yang satu tidak membuka, mengotori, atau mengeluarkan yang lain. */
class AdminAplikasiTest extends TestCase
{
  protected function defineEnvironment($app): void
  {
    parent::defineEnvironment($app);
    $app['config']->set(['auth.guards.panel' => ['driver' => 'session', 'provider' => 'users'], 'threatwatch.guard' => ['web', 'panel']]);
  }

  protected function defineRoutes($router): void
  {
    parent::defineRoutes($router);
    Route::middleware('web')->group(function () {
      Route::post('/login-ingat/{guard?}', fn (Request $r, string $guard = 'web') => Auth::guard($guard)->attempt($r->only('email', 'password'), true) ? 'masuk' : response('salah', 422));
      Route::get('/kosong', fn () => abort(404));
      Route::get('/isi', fn (Request $r) => $r->session()->get('keranjang', 'hilang'));
      Route::get('/isi/baru', fn (Request $r) => $r->session()->put('keranjang', 'isi'));
    });
  }

  public static function penyimpanSession(): array
  {
    return ['database' => ['database'], 'file' => ['file']];
  }

  /** Session disimpan di database: Laravel baru memulihkan loginnya saat session ditulis, jadi terulang di setiap permintaan. */
  #[DataProvider('penyimpanSession')]
  public function test_admin_aplikasi_yang_diingat_tidak_menambah_log_terus_menerus(string $penyimpan): void
  {
    $this->peramban($penyimpan);
    $this->buka('/login-ingat', ['email' => $this->akun()->email, 'password' => 'rahasia-benar'])->assertOk();
    $this->buka(TautanMasuk::alamat(), ['username' => Akun::USERNAME, 'password' => Akun::buat(), 'ingat' => 1])->assertRedirect('/threatwatch');
    $this->sessionHabis(); // misalnya keesokan harinya, keduanya memakai "Ingat saya"

    foreach (['/threatwatch', '/threatwatch/lalu-lintas', ...array_fill(0, 4, '/threatwatch/angka?halaman=ringkasan'), '/', '/cari'] as $alamat) {
      $this->buka($alamat)->assertOk();
    }

    $this->assertSame(['/login-ingat', '/threatwatch/***'], Kunjungan::orderBy('id')->pluck('alamat')->all(), 'hanya dua login yang memakai sandi');
  }

  #[DataProvider('penyimpanSession')]
  public function test_admin_aplikasi_tidak_bisa_membuka_dasbor(string $penyimpan): void
  {
    $this->peramban($penyimpan);
    $budi = $this->akun('threatwatch@contoh.go.id');
    $sandi = Akun::buat();
    $this->buka('/login-ingat', ['email' => $budi->email, 'password' => 'rahasia-benar'])->assertOk();

    foreach (['session' => fn () => null, 'diingat' => $this->sessionHabis(...)] as $cara => $siapkan) {
      $siapkan();
      foreach (['/threatwatch', '/threatwatch/angka', '/threatwatch/lalu-lintas', '/threatwatch/pengaturan', '/threatwatch/bendera/ID'] as $alamat) {
        $this->buka($alamat)->assertNotFound();
      }
      $this->buka(TautanMasuk::alamat())->assertOk()->assertSee('Akun ini khusus dasbor keamanan');
    }

    foreach ([[$budi->email, 'rahasia-benar'], ['threatwatch', 'rahasia-benar'], [$budi->email, $sandi]] as [$username, $coba]) {
      $this->buka(TautanMasuk::alamat(), ['username' => $username, 'password' => $coba])->assertRedirect();
      $this->buka('/threatwatch')->assertNotFound();
    }
  }

  /** Halaman 404 dinilai sesudah session disimpan: memulihkan login di sana menghapus session pengunjungnya. */
  #[DataProvider('penyimpanSession')]
  public function test_menilai_404_tidak_menghapus_session_admin_yang_diingat(string $penyimpan): void
  {
    $this->peramban($penyimpan);
    $this->buka('/login-ingat/panel', ['email' => $this->akun()->email, 'password' => 'rahasia-benar'])->assertOk();
    $this->sessionHabis();

    $this->buka('/isi/baru')->assertOk();
    $this->buka('/kosong')->assertNotFound();
    $this->buka('/isi')->assertSee('isi');
  }

  private function peramban(string $penyimpan): void
  {
    config(['session.driver' => $penyimpan, 'session.files' => storage_path('framework')]);
  }

  /** Satu permintaan dari peramban yang sama: guard dan session dibuat ulang, dan cookie-nya terbawa ke permintaan berikutnya. */
  private function buka(string $alamat, ?array $isi = null): TestResponse
  {
    $this->lupakan();
    $jawab = $isi === null ? $this->get($alamat) : $this->post($alamat, $isi);
    foreach ($jawab->headers->getCookies() as $kuki) {
      $this->withCookie($kuki->getName(), (string) $jawab->getCookie($kuki->getName())->getValue());
    }

    return $jawab;
  }

  private function lupakan(): void
  {
    Auth::forgetGuards();
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    app()->forgetInstance('auth.driver');
  }

  /** Cookie session-nya hilang; cookie "Ingat saya" aplikasinya masih ada. */
  private function sessionHabis(): void
  {
    unset($this->defaultCookies[config('session.cookie')]);
    DB::table('sessions')->delete();
  }
}
