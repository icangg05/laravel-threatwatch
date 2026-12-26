<?php

namespace Threatwatch;

use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;

/**
 * Mendengarkan event login resmi Laravel (Auth::attempt, Fortify, Breeze, Filament). Login yang memakai Auth::validate()
 * atau memeriksa sandi sendiri perlu mengirim event Failed saat gagal; lihat README. Sandinya tidak pernah disimpan.
 */
final class PantauLogin
{
  public function gagal(Failed $kejadian): void
  {
    $isian = array_filter($kejadian->credentials, fn ($nilai, $kunci) => is_string($nilai)
      && ! preg_match('~pass|sandi|token|secret~i', (string) $kunci), ARRAY_FILTER_USE_BOTH);

    Catatan::milik(request())?->loginGagal(reset($isian) ?: null, $kejadian->user !== null);
  }

  public function berhasil(Login $kejadian): void
  {
    $user = $kejadian->user;
    Catatan::milik(request())?->loginBerhasil(
      (string) ($user->email ?? $user->username ?? $user->name ?? $user->getAuthIdentifier()),
      $kejadian->remember ? 'Ingat saya' : null,
    );
  }
}
