<?php

namespace Threatwatch;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Threatwatch\Models\Admin;

/**
 * Login dasbor. Sengaja tidak memakai Auth milik aplikasi: tabel dan sandinya terpisah, dan event Login tidak dikirim,
 * supaya pendengar event di aplikasi (mis. pencatat login terakhir) tidak menerima akun yang tidak dikenalnya. Yang
 * dipakai bersama hanya session-nya, jadi loginnya dititipkan sebentar saat aplikasi mengosongkan session.
 */
final class Akun
{
  public const USERNAME = 'threatwatch';

  private const SESI = 'threatwatch_admin';

  /** Kunci nilai acak yang ikut menentukan sidik(). Belum ada sampai keluarkanLain() pertama kali dipakai. */
  private const ANGKATAN = 'angkatan_login';

  /** Admin yang sedang masuk. Session-nya gugur bila sandinya diganti, atau semua perangkat dikeluarkan, di tempat lain. */
  public static function aktif(): ?Admin
  {
    $sesi = request()->hasSession() ? request()->session()->get(self::SESI) : null;
    if (! is_array($sesi) || ! $admin = Admin::find($sesi['id'])) {
      return null;
    }

    return hash_equals(self::sidik($admin), $sesi['sidik']) ? $admin : null;
  }

  /**
   * Admin yang sedang masuk, atau yang diingat perangkat ini (Ingatan) dan session-nya sudah habis. Hanya untuk halaman dasbor:
   * cookie-nya memang tidak dikirim ke halaman lain.
   */
  public static function pulihkan(): ?Admin
  {
    $admin = self::aktif();
    if ($admin || ! $admin = Ingatan::akun()) {
      return $admin;
    }
    request()->session()->regenerate();
    self::ingat($admin);

    return $admin;
  }

  public static function masuk(string $username, string $sandi, bool $ingat = false): bool
  {
    $admin = Admin::where('username', $username)->first();
    if (! $admin || ! password_verify($sandi, $admin->password)) {
      return false;
    }

    $admin->update(['masuk_pada' => now()]);
    request()->session()->regenerate();
    self::ingat($admin);
    $ingat ? Ingatan::buat($admin) : Ingatan::hapus();

    return true;
  }

  public static function keluar(): void
  {
    request()->session()->forget(self::SESI);
    Ingatan::hapus();
  }

  /** Semua perangkat lain keluar, juga yang memakai "Ingat saya". Perangkat ini tetap masuk, dan tetap diingat bila tadinya begitu. */
  public static function keluarkanLain(Admin $admin): void
  {
    $diingat = Ingatan::akun() !== null; // diperiksa dulu: nilai yang baru melupakan semua perangkat
    DB::table('threatwatch_pengaturan')->updateOrInsert(['kunci' => self::ANGKATAN], ['nilai' => json_encode(Str::random(24))]);
    self::ingat($admin);
    Ingatan::sisakan($diingat ? $admin : null);
  }

  /** Aplikasi akan mengeluarkan penggunanya (event Logout), biasanya disusul session()->invalidate(). */
  public static function titip(): void
  {
    $sesi = request()->hasSession() ? request()->session()->get(self::SESI) : null;
    $sesi && request()->attributes->set(self::SESI, $sesi);
  }

  /** Jawabannya sudah jadi dan session-nya belum disimpan: login dasbor dikembalikan ke session yang baru. */
  public static function kembalikan(): void
  {
    $sesi = request()->attributes->get(self::SESI);
    if ($sesi && ! request()->session()->has(self::SESI)) {
      request()->session()->put(self::SESI, $sesi);
    }
  }

  /** Akun pertama. Mengembalikan sandinya (hanya sekali ini terlihat), atau null bila akunnya sudah ada. */
  public static function buat(): ?string
  {
    if (Admin::exists()) {
      return null;
    }
    $sandi = self::acak();
    Admin::create(['username' => self::USERNAME, 'password' => password_hash($sandi, PASSWORD_DEFAULT), 'dibuat_pada' => now()]);

    return $sandi;
  }

  /** Sandi baru pilihan admin, atau sandi acak bila $sandi null (perintah threatwatch:password). */
  public static function gantiSandi(Admin $admin, ?string $sandi = null): string
  {
    $baru = $sandi ?? self::acak();
    $diingat = $sandi !== null && Ingatan::akun() !== null; // diperiksa dulu: sandi baru melupakan semua perangkat
    $admin->update(['password' => password_hash($baru, PASSWORD_DEFAULT), 'sandi_awal' => $sandi === null]);
    if ($sandi !== null) {
      self::ingat($admin);
      $diingat && Ingatan::buat($admin);
    }

    return $baru;
  }

  private static function acak(): string
  {
    return Str::password(20, symbols: false);
  }

  private static function ingat(Admin $admin): void
  {
    request()->session()->put(self::SESI, ['id' => $admin->id, 'sidik' => self::sidik($admin)]);
  }

  /** Berubah bila sandinya diganti atau semua perangkat dikeluarkan. */
  public static function sidik(Admin $admin): string
  {
    return hash('sha256', $admin->password . DB::table('threatwatch_pengaturan')->where('kunci', self::ANGKATAN)->value('nilai'));
  }
}
