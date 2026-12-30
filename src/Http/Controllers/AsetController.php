<?php

namespace Threatwatch\Http\Controllers;

use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Threatwatch\Tampilan;

/** Font dan bendera dasbor, dikirim dari paket ini sendiri: tanpa CDN, dan tanpa berkas yang perlu di-publish. */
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

  /** Untuk negara yang baru dipilih di Pengaturan; di daftar lain benderanya sudah ditanam di halamannya. */
  public function bendera(string $kode): BinaryFileResponse
  {
    abort_unless(isset(Tampilan::semuaNegara()[$kode]), 404);

    return response()->file(dirname(__DIR__, 3) . "/resources/bendera/$kode.svg", ['Content-Type' => 'image/svg+xml', 'Cache-Control' => 'private, max-age=86400']);
  }
}
