<?php

namespace Threatwatch;

use Illuminate\Http\Request;

/** Apa yang diketahui tentang permintaan yang sedang berjalan; ditulis ke database setelah respons terkirim. */
final class Catatan
{
  public ?string $jenis = null;

  public ?string $aturan = null;

  public ?string $rincian = null;

  public ?string $pengguna = null;

  /** Nama yang dipakai login gagal memang milik sebuah akun. */
  public bool $akunAda = false;

  public ?Temuan $temuan = null;

  public function __construct(public readonly string $ip, public readonly string $jaring) {}

  public static function milik(Request $request): ?self
  {
    return $request->attributes->get(self::class);
  }

  public function tandai(string $jenis, ?string $aturan = null, ?string $rincian = null): void
  {
    [$this->jenis, $this->aturan, $this->rincian] = [$jenis, $aturan, $rincian];
  }
}
