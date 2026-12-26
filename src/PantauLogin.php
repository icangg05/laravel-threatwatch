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
    if (! $catatan = Catatan::milik(request())) {
      return;
    }

    $catatan->tandai('login_gagal', $kejadian->user ? 'Sandi salah' : 'Akun tidak ada');
    $catatan->akunAda = $kejadian->user !== null;
    foreach ($kejadian->credentials as $kunci => $nilai) {
      if (is_string($nilai) && ! preg_match('~pass|sandi|token|secret~i', (string) $kunci)) {
        $catatan->pengguna = $nilai;
        break;
      }
    }
  }

  public function berhasil(Login $kejadian): void
  {
    if (! $catatan = Catatan::milik(request())) {
      return;
    }

    $catatan->tandai('login_berhasil', $kejadian->remember ? 'Ingat saya' : null);
    $user = $kejadian->user;
    $catatan->pengguna = (string) ($user->email ?? $user->username ?? $user->name ?? $user->getAuthIdentifier());
  }
}
