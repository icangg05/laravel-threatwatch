<?php

namespace Threatwatch;

use Illuminate\Auth\Events\Attempting;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Lockout;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\SessionGuard;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Livewire\Component;
use Throwable;

/**
 * Mendengarkan event login resmi Laravel (Auth::attempt, Fortify, Breeze, Filament). Login yang memakai Auth::validate()
 * atau memeriksa sandi sendiri perlu mengirim event Failed saat gagal; lihat README. Sandinya tidak pernah disimpan.
 */
final class PantauLogin
{
  /**
   * Sebelum sandinya diperiksa: tolak bila akunnya sedang ditebak dari banyak IP (PenjagaAkun), atau bila nama ini baru saja
   * tiga kali salah dari jaringan yang sama. Yang kedua hanya bila aplikasinya belum menahan sendiri, kecuali config
   * tahan_login dipaksa true atau false.
   */
  public function mencoba(Attempting $kejadian): void
  {
    if (! $catatan = Catatan::milik(request())) {
      return;
    }

    $isian = self::isian($kejadian->credentials);
    $catatan->namaLogin = reset($isian) ?: null;
    $this->jagaAkun($catatan, $kejadian->guard, $isian);

    $atur = config('threatwatch.tahan_login', 'otomatis');
    if ($atur === false || ($atur !== true && PenahanAplikasi::berjalan())) {
      return;
    }

    $catatan->kunciTahan = Penahan::kunci($catatan->jaring, (string) reset($isian));
    if ($sisa = Penahan::sisa($catatan->kunciTahan)) {
      $catatan->tandai('dibatasi', 'Login ditahan ' . Penahan::LAMA . ' detik');
      $catatan->pengguna = reset($isian) ?: null;
      event(new Lockout(request()));

      throw ValidationException::withMessages([self::kolom((string) key($isian)) => Penahan::pesan($sisa)])->status(429);
    }
  }

  public function gagal(Failed $kejadian): void
  {
    if (! $catatan = Catatan::milik(request())) {
      return;
    }

    $isian = self::isian($kejadian->credentials);
    $catatan->loginGagal(reset($isian) ?: null, $kejadian->user !== null);
    $catatan->namaDepan = $kejadian->user ? null : self::namaDepan($kejadian->guard, (string) key($isian), (string) reset($isian));
    $catatan->kunciTahan && Penahan::salah($catatan->kunciTahan);
  }

  public function berhasil(Login $kejadian): void
  {
    if (self::dipulihkan($kejadian)) {
      return;
    }

    $user = $kejadian->user;
    $catatan = Catatan::milik(request());
    $catatan?->kunciTahan && Penahan::lepas($catatan->kunciTahan);
    $catatan?->loginBerhasil(
      (string) ($user->email ?? $user->username ?? $user->name ?? $user->getAuthIdentifier()),
      $kejadian->remember ? 'Ingat saya' : null,
    );
    $catatan && app(PenjagaAkun::class)->kenali(request(), $catatan->namaLogin, $user->email ?? null, $user->username ?? null);
  }

  /** @param  array<string, string>  $isian */
  private function jagaAkun(Catatan $catatan, ?string $guard, array $isian): void
  {
    $nama = (string) reset($isian);
    $ditahan = false;
    try {
      if (! $ditahan = app(PenjagaAkun::class)->menahan(request(), $catatan, $nama)) {
        return;
      }

      $catatan->tandai('dibatasi', PenjagaAkun::ATURAN);
      $catatan->pengguna = $nama;
      $catatan->namaDepan = self::namaDepan($guard, (string) key($isian), $nama);
      $catatan->akunAda = app(Penilai::class)->terlarang($nama) && self::adaAkun($guard, [(string) key($isian) => $nama]);
    } catch (Throwable) {
      if (! $ditahan) {
        return; // Tabel belum ada atau database mati: loginnya diteruskan seperti biasa.
      }
    }
    event(new Lockout(request()));

    throw ValidationException::withMessages([self::kolom((string) key($isian)) => PenjagaAkun::PESAN])->status(429);
  }

  /**
   * Login "Ingat saya" yang dipulihkan Laravel dari cookie-nya, tanpa sandi. Itu bukan login baru, dan bisa terjadi di setiap
   * permintaan: bila session disimpan di database, Laravel baru memulihkannya saat session ditulis, jadi hasilnya tidak
   * pernah ikut tersimpan. Login yang memakai sandi dikenali dari penggunanya, yang baru dipasang ke guard sesudah event ini.
   */
  private static function dipulihkan(Login $kejadian): bool
  {
    try {
      $guard = $kejadian->remember ? Auth::guard($kejadian->guard) : null;
    } catch (Throwable) {
      return false; // event yang dikirim aplikasinya sendiri, dengan nama guard yang tidak terdaftar
    }

    return $guard instanceof SessionGuard && $guard->viaRemember() && $guard->getUser() === $kejadian->user;
  }

  /**
   * "superadmin@gmail.com" dinilai sebagai "superadmin", kecuali ada akun dengan nama depan itu: pemiliknya bisa saja hanya
   * salah menulis domainnya. Penyedia akun yang tidak bisa ditanyai dianggap punya, supaya tidak ada yang keliru diblokir.
   */
  private static function namaDepan(?string $guard, string $kolom, string $isian): ?string
  {
    $depan = mb_strtolower(trim(Str::before($isian, '@')));
    if (! str_contains($isian, '@') || ! app(Penilai::class)->terlarang($depan)) {
      return null;
    }

    $cocok = fn ($kueri) => $kueri->where(fn ($q) => $q->where($kolom, $depan)->orWhere($kolom, 'like', "$depan@%"));

    return self::adaAkun($guard, [$kolom => $cocok]) ? null : $depan;
  }

  private static function adaAkun(?string $guard, array $syarat): bool
  {
    try {
      return Auth::guard($guard)->getProvider()->retrieveByCredentials($syarat) !== null;
    } catch (Throwable) {
      return true;
    }
  }

  /** Isian login tanpa sandi: nama kolom => isinya. */
  private static function isian(array $kredensial): array
  {
    return array_filter($kredensial, fn ($nilai, $kunci) => is_string($nilai)
      && ! preg_match('~pass|sandi|token|secret~i', (string) $kunci), ARRAY_FILTER_USE_BOTH);
  }

  /** Tempat pesannya ditampilkan. Di komponen Livewire, isiannya sering berada di dalam objek form (form.email). */
  private static function kolom(string $kolom): string
  {
    $kolom = $kolom ?: 'email';
    foreach (class_exists(Component::class, false) ? debug_backtrace(DEBUG_BACKTRACE_PROVIDE_OBJECT | DEBUG_BACKTRACE_IGNORE_ARGS) : [] as $langkah) {
      if (! ($langkah['object'] ?? null) instanceof Component) {
        continue;
      }
      foreach (get_object_vars($langkah['object']) as $nama => $isi) {
        if (is_object($isi) ? property_exists($isi, $kolom) : is_array($isi) && array_key_exists($kolom, $isi)) {
          return "$nama.$kolom";
        }
      }
      break;
    }

    return $kolom;
  }
}
