<?php

namespace Threatwatch\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Threatwatch\Akun;
use Threatwatch\AlamatIp;
use Threatwatch\Pembaru;
use Threatwatch\Threatwatch;

/** Pembaruan paket di menu Pemeriksaan. Yang mengubah situs selalu meminta sandi dasbor lagi. */
final class PembaruanController
{
  public function __construct(private Pembaru $pembaru) {}

  public function rencana(Request $request): RedirectResponse|JsonResponse
  {
    $jenis = $request->validate(['jenis' => 'required|in:paket,threatwatch'])['jenis'];

    return $this->ke($this->pembaru->rencana($jenis, self::pelaku($request)));
  }

  public function pasang(Request $request): RedirectResponse|JsonResponse
  {
    $this->periksaSandi($request);

    return $this->ke($this->pembaru->pasang((string) $request->input('id'), self::pelaku($request)));
  }

  public function kembalikan(Request $request): RedirectResponse|JsonResponse
  {
    $this->periksaSandi($request);

    return $this->ke($this->pembaru->kembalikan(self::pelaku($request)));
  }

  public function tutup(): RedirectResponse
  {
    Pembaru::tutup();

    return redirect()->route('threatwatch.pemeriksaan');
  }

  /** Ditanyakan berulang oleh halamannya selama prosesnya berjalan. */
  public function keadaan(): JsonResponse
  {
    $s = Pembaru::keadaan();

    // versi: kode dasbornya sendiri ikut berganti setelah Threatwatch diperbarui, jadi halamannya perlu dimuat ulang.
    return response()->json(['selesai' => $s === null || $s['selesai'] !== null, 'persen' => $s['persen'] ?? 100, 'kerja' => $s['tulisan'] ?? '', 'versi' => Threatwatch::VERSI])
      ->header('Cache-Control', 'no-store');
  }

  /** Supaya proyek di komputer pengembang memakai versi yang sama. */
  public function unduhLock(): BinaryFileResponse
  {
    abort_unless(is_file(base_path('composer.lock')), 404);

    return response()->download(base_path('composer.lock'), 'composer.lock', ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store']);
  }

  /** Tombolnya dikirim dasbor.js tanpa pindah halaman; tanpa JavaScript, kembali ke halamannya. */
  private function ke(?string $galat): RedirectResponse|JsonResponse
  {
    if (request()->expectsJson()) {
      return response()->json(['message' => $galat], $galat === null ? 200 : 409);
    }
    $ke = redirect()->to(route('threatwatch.pemeriksaan') . '#pembaruan');

    return $galat === null ? $ke : $ke->withErrors(['pembaruan' => $galat]);
  }

  private function periksaSandi(Request $request): void
  {
    $request->validate(['sandi' => ['required', 'string', function ($isian, $nilai, $gagal) {
      password_verify((string) $nilai, Akun::aktif()->password) || $gagal('Sandi dasbor tidak cocok, jadi tidak ada yang diubah.');
    }]], ['sandi.required' => 'Tulis sandi dasbor.']);
  }

  private static function pelaku(Request $request): string
  {
    return Akun::aktif()->username . ' dari ' . AlamatIp::dari($request);
  }
}
