<?php

namespace Threatwatch;

use Illuminate\Support\Facades\RateLimiter;

/** Tiga kali salah sandi dalam 10 menit menahan percobaan berikutnya 60 detik penuh, dihitung dari kesalahan ketiga. */
final class Penahan
{
  public const MAKS_SALAH = 3;

  public const LAMA = 60;

  private const JENDELA = 600;

  public static function kunci(string $jaring, string $nama = ''): string
  {
    return 'threatwatch-tahan:' . sha1($jaring . '|' . mb_strtolower(trim($nama)));
  }

  /** Sisa detik, atau 0 bila tidak sedang ditahan. */
  public static function sisa(string $kunci): int
  {
    return RateLimiter::tooManyAttempts("$kunci:kunci", 1) ? max(1, RateLimiter::availableIn("$kunci:kunci")) : 0;
  }

  public static function salah(string $kunci): void
  {
    if (RateLimiter::hit($kunci, self::JENDELA) >= self::MAKS_SALAH) {
      RateLimiter::clear($kunci);
      RateLimiter::hit("$kunci:kunci", self::LAMA);
    }
  }

  public static function lepas(string $kunci): void
  {
    RateLimiter::clear($kunci);
    RateLimiter::clear("$kunci:kunci");
  }

  public static function pesan(int $sisa): string
  {
    return "Terlalu banyak percobaan. Coba lagi dalam $sisa detik.";
  }
}
