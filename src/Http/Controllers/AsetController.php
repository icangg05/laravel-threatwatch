<?php

namespace Threatwatch\Http\Controllers;

use Symfony\Component\HttpFoundation\BinaryFileResponse;

/** Font dasbor, dikirim dari paket ini sendiri: tanpa CDN, dan tanpa berkas yang perlu di-publish. */
final class AsetController
{
  public function __invoke(string $nama): BinaryFileResponse
  {
    abort_unless($nama === 'roboto', 404);

    return response()->file(dirname(__DIR__, 3) . "/resources/fonts/$nama.woff2", [
      'Content-Type' => 'font/woff2',
      'Cache-Control' => 'public, max-age=31536000, immutable',
    ]);
  }
}
