<?php

namespace Threatwatch\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Threatwatch\Akun;
use Threatwatch\AlamatIp;
use Threatwatch\Catatan;
use Threatwatch\Models\Admin;

/** Login dasbor. Tiga kali salah menahan login 1 menit; sepuluh kali dalam 1 jam memblokir IP-nya (Penilai). */
final class MasukController
{
  private const MAKS_SALAH = 3;

  private const LAMA_TAHAN = 60;

  public function form()
  {
    return Akun::aktif()
      ? redirect()->route('threatwatch.ringkasan')
      : response()->view('threatwatch::masuk', ['adaAkun' => Admin::exists()])->header('Cache-Control', 'no-store, private');
  }

  public function masuk(Request $request): RedirectResponse
  {
    $data = $request->validate(['username' => 'required|string|max:100', 'password' => 'required|string|max:200'], [
      'username.required' => 'Tulis username.', 'password.required' => 'Tulis kata sandi.',
    ]);

    $ulang = fn (string $pesan) => back()->withInput(['username' => $data['username']])->withErrors(['username' => $pesan]);
    $kunci = 'threatwatch-masuk:' . AlamatIp::jaring(AlamatIp::dari($request));
    if (RateLimiter::tooManyAttempts($kunci, self::MAKS_SALAH)) {
      return $ulang('Terlalu banyak percobaan. Coba lagi dalam ' . max(1, RateLimiter::availableIn($kunci)) . ' detik.');
    }

    if (! Akun::masuk($data['username'], $data['password'])) {
      RateLimiter::hit($kunci, self::LAMA_TAHAN);
      // akunAda: salah ketik "admin" di sini cukup dihitung, tidak langsung diblokir sebagai nama terlarang.
      Catatan::milik($request)?->loginGagal($data['username'], true, 'Login dasbor Threatwatch');

      return $ulang('Username atau kata sandi salah.');
    }

    RateLimiter::clear($kunci);
    Catatan::milik($request)?->loginBerhasil($data['username'], 'Login dasbor Threatwatch');

    return redirect()->route('threatwatch.ringkasan');
  }

  public function keluar(): RedirectResponse
  {
    Akun::keluar();

    return redirect()->route('threatwatch.masuk');
  }

  public function gantiSandi(Request $request): RedirectResponse
  {
    $data = $request->validate([
      'sandi_sekarang' => ['required', 'string', function ($isian, $nilai, $gagal) {
        password_verify((string) $nilai, Akun::aktif()->password) || $gagal('Sandi sekarang tidak cocok.');
      }],
      'sandi_baru' => 'required|string|min:12|max:72|confirmed',
    ], [
      'sandi_sekarang.required' => 'Tulis sandi sekarang.',
      'sandi_baru.required' => 'Tulis sandi baru.',
      'sandi_baru.min' => 'Sandi baru minimal 12 karakter.',
      'sandi_baru.max' => 'Sandi baru paling panjang 72 karakter.',
      'sandi_baru.confirmed' => 'Ulangan sandi baru tidak sama.',
    ]);
    Akun::gantiSandi(Akun::aktif(), $data['sandi_baru']);

    return back()->with('threatwatch', 'Sandi diganti. Perangkat lain yang masih masuk otomatis keluar.');
  }
}
