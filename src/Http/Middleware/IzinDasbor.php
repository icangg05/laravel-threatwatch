<?php

namespace Threatwatch\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Route;
use Symfony\Component\HttpFoundation\Response;

/** Dasbor hanya untuk pengguna yang lolos Gate "threatwatch". Tamu diarahkan ke halaman login aplikasi. */
final class IzinDasbor
{
  public function handle(Request $request, Closure $next): Response
  {
    if (Gate::check('threatwatch')) {
      return $next($request);
    }

    if (Penjaga::sudahLogin()) {
      abort(403);
    }

    $masuk = (string) config('threatwatch.masuk');

    return redirect()->guest(Route::has($masuk) ? route($masuk) : url($masuk));
  }
}
