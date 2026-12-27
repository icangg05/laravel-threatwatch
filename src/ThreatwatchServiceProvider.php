<?php

namespace Threatwatch;

use Illuminate\Auth\Events\Attempting;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Routing\Events\ResponsePrepared;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Threatwatch\Http\Middleware\Penjaga;
use Threatwatch\Http\Middleware\PeriksaKiriman;

final class ThreatwatchServiceProvider extends ServiceProvider
{
  public function register(): void
  {
    $this->mergeConfigFrom(__DIR__ . '/../config/threatwatch.php', 'threatwatch');

    $this->app->scoped(Pengaturan::class);
    $this->app->scoped(Notifikasi::class);
    $this->app->bind(BotResmi::class, fn () => new BotResmi);
  }

  public function boot(Router $router): void
  {
    $this->loadMigrationsFrom(__DIR__ . '/../database/migrations');
    $this->loadViewsFrom(__DIR__ . '/../resources/views', 'threatwatch');

    // Terpasang sendiri: aplikasi tidak perlu mengubah bootstrap/app.php atau rutenya.
    $kernel = $this->app->make(Kernel::class);
    $kernel->prependMiddleware(Penjaga::class);
    method_exists($kernel, 'appendMiddlewareToGroup') && $router->hasMiddlewareGroup('web')
      ? $kernel->appendMiddlewareToGroup('web', PeriksaKiriman::class)
      : $router->pushMiddlewareToGroup('web', PeriksaKiriman::class);

    Event::listen(Attempting::class, [PantauLogin::class, 'mencoba']);
    Event::listen(Failed::class, [PantauLogin::class, 'gagal']);
    Event::listen(Login::class, [PantauLogin::class, 'berhasil']);

    // Keluar dari aplikasi tidak ikut mengeluarkan dari dasbor. Lewat event, bukan middleware, karena panel seperti Filament
    // tidak memakai grup web.
    Event::listen(Logout::class, fn () => Akun::titip());
    Event::listen(ResponsePrepared::class, fn () => Akun::kembalikan());

    if (! $this->app->routesAreCached()) {
      Route::middleware('web')
        ->prefix((string) config('threatwatch.alamat'))->name('threatwatch.')
        ->group(__DIR__ . '/../routes/web.php');
    }

    if ($this->app->runningInConsole()) {
      $this->publishes([__DIR__ . '/../config/threatwatch.php' => config_path('threatwatch.php')], 'threatwatch-config');
      $this->commands([Console\Pasang::class, Console\Blokir::class, Console\Lepas::class, Console\Sandi::class, Console\Tautan::class, Console\Status::class, Console\Periksa::class, Console\Perbarui::class]);
    }
  }
}
