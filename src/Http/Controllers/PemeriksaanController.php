<?php

namespace Threatwatch\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Threatwatch\Htaccess;
use Threatwatch\Pembaru;
use Threatwatch\Pemeriksa;
use Threatwatch\PemeriksaKesehatan;

/** Menu Pemeriksaan: hasil pemeriksaan berkas dan kesehatan, dan tombol untuk menjalankannya sekarang. */
final class PemeriksaanController
{
  /** Lama satu langkah dari dasbor (detik); perambannya meminta langkah berikutnya sampai selesai. */
  private const LANGKAH = 2.0;

  public function __construct(private Pemeriksa $pemeriksa) {}

  public function tampil(Request $request, DasborController $dasbor)
  {
    $h = Pemeriksa::hasil();

    return $dasbor->tampil('pemeriksaan', [
      'hasil' => $h,
      'apache' => Htaccess::letak($request)['apache'],
      'kesehatan' => PemeriksaKesehatan::daftar($h['luar'] ?? [], $request->getHost()),
      'paket' => $h['luar']['paket']['paket'] ?? [],
      'pembaruan' => Pembaru::keadaan(),
      'cadangan' => Pembaru::cadangan(),
      'halangan' => Pembaru::halangan(),
      'kelompok' => collect($h['berubah'] ?? [])->groupBy(fn (array $b) => self::kelompok($b[0]))->sortKeys(),
    ]);
  }

  public function langkah(Request $request): JsonResponse
  {
    return response()->json($this->pemeriksa->langkah(self::LANGKAH, Htaccess::letak($request)['folder'])
      ?? ['galat' => 'Folder storage/framework/threatwatch tidak bisa ditulis.']);
  }

  public function terima(Request $request): RedirectResponse
  {
    $jumlah = $this->pemeriksa->terima((string) $request->input('tanda'));

    return $jumlah === null
      ? back()->withErrors(['berkas' => 'Hasilnya sudah diperbarui sejak halaman ini dibuka. Lihat lagi daftarnya, lalu setujui.'])
      : back()->with('threatwatch', "$jumlah berkas disetujui. Anda dikabari lagi hanya bila ada yang berubah sesudah ini.");
  }

  public function aman(Request $request): RedirectResponse
  {
    $berkas = $this->pemeriksa->aman((string) $request->input('id'));

    return $berkas === null
      ? back()->withErrors(['berkas' => 'Temuan itu sudah tidak ada di hasil terakhir.'])
      : back()->with('threatwatch', "$berkas ditandai aman. Bila isinya berubah, berkas ini muncul lagi.");
  }

  public function hapus(Request $request): RedirectResponse
  {
    ['berkas' => $berkas, 'galat' => $galat] = $this->pemeriksa->hapus((string) $request->input('id'));

    return $galat ? back()->withErrors(['berkas' => $galat]) : back()->with('threatwatch', "$berkas dihapus.");
  }

  /** Folder untuk mengelompokkan berkas yang berubah: satu paket di vendor, atau dua tingkat pertama. */
  private static function kelompok(string $berkas): string
  {
    $bagian = array_slice(explode('/', $berkas), 0, -1);

    return implode('/', array_slice($bagian, 0, ($bagian[0] ?? '') === 'vendor' ? 3 : 2)) ?: 'Folder utama';
  }
}
