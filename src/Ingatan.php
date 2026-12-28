<?php

namespace Threatwatch;

use Illuminate\Support\Facades\Cookie as Antrean;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\Cookie;
use Threatwatch\Models\Admin;

/**
 * "Ingat saya" di login dasbor. Tiap perangkat mendapat token acak sendiri di cookie yang hanya dikirim ke alamat dasbor;
 * di database hanya ada sidiknya, bersama akun dan sidik sandinya. Jadi keluar hanya melupakan perangkat itu, dan
 * mengganti sandi melupakan semuanya.
 */
final class Ingatan
{
  /** Pilihan di Pengaturan: detik => tulisan. */
  public const LAMA = [86400 => '1 hari', 7 * 86400 => '7 hari', 30 * 86400 => '30 hari', 90 * 86400 => '90 hari'];

  private const COOKIE = 'threatwatch_ingat';

  private const KUNCI = 'ingatan';

  /** Lebih dari ini, yang paling lama dilupakan. */
  private const MAKS = 20;

  /** Tulisan lamanya, mis. "30 hari". */
  public static function tulisan(): string
  {
    return self::LAMA[self::lama()] ?? round(self::lama() / 86400) . ' hari';
  }

  /** Ingat perangkat ini; token lamanya, bila ada, diganti. */
  public static function buat(Admin $admin): void
  {
    $token = Str::random(60);
    self::simpan([self::sidik($token) => ['id' => $admin->id, 'sandi' => Akun::sidik($admin), 'sejak' => now()->getTimestamp()]] + self::lain());
    self::kirim($token, now()->getTimestamp() + self::lama());
  }

  /** Akun yang diingat perangkat ini, atau null. Dihitung sejak login terakhirnya dengan sandi, menurut lama yang berlaku sekarang. */
  public static function akun(): ?Admin
  {
    $token = request()->cookie(self::COOKIE);
    $catatan = is_string($token) && $token !== '' ? self::semua()[self::sidik($token)] ?? null : null;
    if (! $catatan || ! self::berlaku($catatan) || ! $admin = Admin::find($catatan['id'])) {
      return null;
    }

    return hash_equals(Akun::sidik($admin), $catatan['sandi']) ? $admin : null;
  }

  /** Lupakan semua perangkat selain ini. Yang ini tetap dihitung dari login terakhirnya; null = perangkat ini juga dilupakan. */
  public static function sisakan(?Admin $admin): void
  {
    $kunci = self::sidik((string) request()->cookie(self::COOKIE));
    $ini = $admin ? self::semua()[$kunci] ?? null : null;
    self::simpan($ini ? [$kunci => ['sandi' => Akun::sidik($admin)] + $ini] : []);
  }

  /** Lupakan perangkat ini. */
  public static function hapus(): void
  {
    if (request()->hasCookie(self::COOKIE)) {
      self::simpan(self::lain());
      self::kirim('', 1);
    }
  }

  private static function lama(): int
  {
    return (int) app(Pengaturan::class)->ambil('lama_ingat');
  }

  private static function berlaku(array $catatan): bool
  {
    return $catatan['sejak'] + self::lama() > now()->getTimestamp();
  }

  /** Perangkat lain yang masih diingat. */
  private static function lain(): array
  {
    return array_diff_key(array_filter(self::semua(), self::berlaku(...)), [self::sidik((string) request()->cookie(self::COOKIE)) => 1]);
  }

  private static function semua(): array
  {
    return (array) json_decode((string) DB::table('threatwatch_pengaturan')->where('kunci', self::KUNCI)->value('nilai'), true);
  }

  private static function simpan(array $semua): void
  {
    DB::table('threatwatch_pengaturan')->updateOrInsert(['kunci' => self::KUNCI], ['nilai' => json_encode((object) array_slice($semua, 0, self::MAKS, true))]);
  }

  private static function sidik(string $token): string
  {
    return hash('sha256', $token);
  }

  /** Tanpa domain, supaya tidak ikut terkirim ke subdomain. */
  private static function kirim(string $token, int $sampai): void
  {
    $jalur = (string) parse_url(url(trim((string) config('threatwatch.alamat'), '/')), PHP_URL_PATH);
    Antrean::queue(new Cookie(self::COOKIE, $token, $sampai, $jalur ?: '/', secure: (bool) (config('session.secure') ?? request()->isSecure()), httpOnly: true, sameSite: 'lax'));
  }
}
