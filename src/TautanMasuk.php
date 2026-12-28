<?php

namespace Threatwatch;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Throwable;

/**
 * Link login dasbor: /threatwatch/{token}. Tanpa token yang benar, jawabannya 404 seperti halaman yang memang tidak ada,
 * jadi halaman loginnya tidak bisa ditebak. Dibuat threatwatch:install, diperbarui dari Pengaturan atau threatwatch:link.
 */
final class TautanMasuk
{
  /** Dipakai juga sebagai pola rutenya. */
  public const PANJANG = 24;

  private const KUNCI = 'token_masuk';

  public static function cocok(string $token): bool
  {
    $benar = self::token();

    return $benar !== null && hash_equals($benar, $token);
  }

  /** Alamat lengkapnya; dibuat dulu bila belum ada (mis. baru diperbarui dari versi yang belum memakai token). */
  public static function alamat(): string
  {
    return self::susun(self::token() ?? self::baru());
  }

  /** Token baru; link yang lama langsung tidak berlaku. */
  public static function baru(): string
  {
    $token = Str::random(self::PANJANG);
    DB::table('threatwatch_pengaturan')->updateOrInsert(['kunci' => self::KUNCI], ['nilai' => json_encode($token)]);

    return $token;
  }

  /** Alamat untuk dicatat di Log Keamanan, tanpa tokennya. */
  public static function samarkan(string $alamat): string
  {
    $token = self::token();

    return $token === null ? $alamat : str_replace($token, '***', $alamat);
  }

  private static function token(): ?string
  {
    try {
      $nilai = DB::table('threatwatch_pengaturan')->where('kunci', self::KUNCI)->value('nilai');
    } catch (Throwable) {
      return null; // tabelnya belum dibuat
    }

    return $nilai === null ? null : (string) json_decode($nilai);
  }

  // url(), bukan route(): cache rute lama di server belum mengenal rutenya.
  private static function susun(string $token): string
  {
    return url(trim((string) config('threatwatch.alamat'), '/') . "/$token");
  }
}
