<?php

namespace Threatwatch\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Threatwatch\Akun;

/**
 * Dasbor hanya untuk akun Threatwatch (Threatwatch\Akun); login di aplikasi tidak berlaku di sini. Yang belum masuk
 * mendapat 404, bukan dialihkan ke halaman login, karena itu akan membocorkan link loginnya.
 */
final class IzinDasbor
{
  public function handle(Request $request, Closure $next): Response
  {
    abort_unless((bool) Akun::pulihkan(), 404);

    return $next($request);
  }
}
