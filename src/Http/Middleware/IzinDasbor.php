<?php

namespace Threatwatch\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Threatwatch\Akun;

/** Dasbor hanya untuk akun Threatwatch (Threatwatch\Akun); login di aplikasi tidak berlaku di sini. */
final class IzinDasbor
{
  public function handle(Request $request, Closure $next): Response
  {
    if (Akun::aktif()) {
      return $next($request);
    }

    return $request->expectsJson() ? response()->json(['message' => 'Silakan masuk lagi.'], 401) : redirect()->route('threatwatch.masuk');
  }
}
