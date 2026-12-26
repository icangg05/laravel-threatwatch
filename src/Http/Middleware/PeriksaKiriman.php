<?php

namespace Threatwatch\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Threatwatch\Catatan;
use Threatwatch\Detektor;
use Threatwatch\Pengaturan;
use Throwable;

/**
 * Akhir grup `web`: memeriksa isi form dan kiriman Livewire dari tamu. Dijalankan setelah session, karena kiriman
 * pengguna yang sudah login dilewati: editor di panel admin memang mengirim HTML.
 */
final class PeriksaKiriman
{
  public function handle(Request $request, Closure $next): Response
  {
    $catatan = Catatan::milik($request);
    if (! $catatan || $catatan->temuan || $request->isMethodSafe()) {
      return $next($request);
    }

    try {
      $catatan->temuan = Penjaga::sudahLogin() ? null : app(Detektor::class)->kiriman($request);
      if ($catatan->temuan && app(Pengaturan::class)->melindungi()) {
        return Penjaga::tolakSerangan($request);
      }
    } catch (Throwable $galat) {
      report($galat);
    }

    return $next($request);
  }
}
