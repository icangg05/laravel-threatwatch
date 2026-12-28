<?php

namespace Threatwatch\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Threatwatch\Akun;
use Threatwatch\AlamatIp;
use Threatwatch\Catatan;
use Threatwatch\Models\Admin;
use Threatwatch\Models\Kunjungan;
use Threatwatch\Notifikasi;
use Threatwatch\Penahan;
use Threatwatch\Penilai;
use Threatwatch\TautanMasuk;

/** Login dasbor. Tiga kali salah menahan login 1 menit; terlalu sering, atau memakai nama terlarang, memblokir IP-nya (Penilai). */
final class MasukController
{
  public function form(string $token)
  {
    abort_unless(TautanMasuk::cocok($token), 404);

    return Akun::pulihkan()
      ? redirect()->route('threatwatch.ringkasan')
      : response()->view('threatwatch::masuk')->header('Cache-Control', 'no-store, private');
  }

  public function masuk(Request $request, string $token, Penilai $penilai): RedirectResponse
  {
    abort_unless(TautanMasuk::cocok($token), 404);
    $data = $request->validate(['username' => 'required|string|max:100', 'password' => 'required|string|max:200'], [
      'username.required' => 'Tulis username.', 'password.required' => 'Tulis kata sandi.',
    ]);

    $ulang = fn (string $pesan) => back()->withInput(['username' => $data['username'], 'ingat' => $request->boolean('ingat')])->withErrors(['username' => $pesan]);
    $kunci = Penahan::kunci(AlamatIp::jaring(AlamatIp::dari($request)));
    $akunAda = Admin::where('username', $data['username'])->exists();
    // Nama terlarang tidak ikut menunggu: percobaannya diteruskan supaya IP-nya langsung diblokir (Penilai).
    if (($akunAda || ! $penilai->terlarang($data['username'])) && $sisa = Penahan::sisa($kunci)) {
      return $ulang(Penahan::pesan($sisa));
    }

    if (! Akun::masuk($data['username'], $data['password'], $request->boolean('ingat'))) {
      Penahan::salah($kunci);
      Catatan::milik($request)?->loginGagal($data['username'], $akunAda, Kunjungan::LOGIN_DASBOR);

      return $ulang('Username atau kata sandi salah.');
    }

    Penahan::lepas($kunci);
    Catatan::milik($request)?->loginBerhasil($data['username'], Kunjungan::LOGIN_DASBOR);

    return redirect()->route('threatwatch.ringkasan');
  }

  public function keluar(): RedirectResponse
  {
    Akun::keluar();

    return redirect()->to(TautanMasuk::alamat());
  }

  public function gantiLink(Notifikasi $notifikasi): RedirectResponse
  {
    TautanMasuk::baru();
    $notifikasi->pengaturan('Link login dasbor diganti', 'Link yang lama sudah tidak bisa dibuka.', self::pelaku());

    return back()->with('threatwatch', 'Link login diganti. Simpan yang baru, karena yang lama sudah tidak bisa dibuka.');
  }

  public function keluarkanLain(Notifikasi $notifikasi): RedirectResponse
  {
    Akun::keluarkanLain(Akun::aktif());
    $notifikasi->pengaturan('Semua perangkat lain dikeluarkan dari dasbor', 'Untuk memakainya lagi, masuk dengan sandi lewat link login.', self::pelaku());

    return back()->with('threatwatch', 'Semua perangkat lain sudah dikeluarkan. Perangkat ini tetap masuk.');
  }

  public function gantiSandi(Request $request, Notifikasi $notifikasi): RedirectResponse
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
    $notifikasi->pengaturan('Sandi dasbor diganti', 'Perangkat lain yang masih masuk otomatis keluar.', self::pelaku());

    return back()->with('threatwatch', 'Sandi diganti. Perangkat lain yang masih masuk otomatis keluar.');
  }

  private static function pelaku(): string
  {
    return Akun::aktif()->username . ' dari ' . AlamatIp::dari(request());
  }
}
