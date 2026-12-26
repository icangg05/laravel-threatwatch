<?php

namespace Threatwatch;

use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Threatwatch\Http\Middleware\IzinDasbor;
use Threatwatch\Http\Middleware\Penjaga;
use Threatwatch\Http\Middleware\PeriksaKiriman;

final class ThreatwatchServiceProvider extends ServiceProvider
{
  public function register(): void
  {
    $this->mergeConfigFrom(__DIR__ . '/../config/threatwatch.php', 'threatwatch');

    $this->app->scoped(Pengaturan::class);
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

    Event::listen(Failed::class, [PantauLogin::class, 'gagal']);
    Event::listen(Login::class, [PantauLogin::class, 'berhasil']);

    // Tertutup sampai aplikasi menentukan siapa yang boleh (app/Providers/ThreatwatchServiceProvider.php).
    Gate::has('threatwatch') || Gate::define('threatwatch', fn ($pengguna = null) => $this->app->environment('local'));

    if (! $this->app->routesAreCached()) {
      Route::middleware(['web', IzinDasbor::class])
        ->prefix((string) config('threatwatch.alamat'))->name('threatwatch.')
        ->group(__DIR__ . '/../routes/web.php');
    }

    if ($this->app->runningInConsole()) {
      $this->publishes([__DIR__ . '/../config/threatwatch.php' => config_path('threatwatch.php')], 'threatwatch-config');
      $this->commands([Console\Pasang::class, Console\Blokir::class, Console\Lepas::class, Console\Status::class]);
    }
  }
}
