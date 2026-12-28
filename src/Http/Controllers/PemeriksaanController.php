<?php

namespace Threatwatch\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Threatwatch\Ekspor;
use Threatwatch\Htaccess;
use Threatwatch\Pembaru;
use Threatwatch\Pemeriksa;
use Threatwatch\PemeriksaKesehatan;

/** Menu Pemeriksaan: hasil pemeriksaan berkas dan kesehatan, dan tombol untuk menjalankannya sekarang. */
final class PemeriksaanController
{
  /** Lama satu langkah dari dasbor (detik); perambannya meminta langkah berikutnya sampai selesai. */
  private const LANGKAH = 2.0;

  private const TIDAK_ADA = 'Temuan itu sudah tidak ada di hasil terakhir.';

  public function __construct(private Pemeriksa $pemeriksa) {}

  public function tampil(Request $request, DasborController $dasbor)
  {
    $h = Pemeriksa::hasil();
    $luar = Pemeriksa::luar();
    $kesehatan = collect(PemeriksaKesehatan::daftar($luar, $request->getHost()))->keyBy('kunci');

    return $dasbor->tampil('pemeriksaan', [
      'hasil' => $h,
      'apache' => Htaccess::letak($request)['apache'],
      'kesehatan' => $kesehatan->except(Pemeriksa::VERSI),
      'versi' => $kesehatan->only(Pemeriksa::VERSI)->map(fn (array $k) => $k + ['waktu' => $luar["$k[kunci]_waktu"] ?? null]),
      'paket' => $luar['paket']['paket'] ?? [],
      'pembaruan' => Pembaru::keadaan(),
      'cadangan' => Pembaru::cadangan(),
      'halangan' => Pembaru::halangan(),
      'terhapus' => Pemeriksa::terakhirDihapus(),
      'kelompok' => collect($h['berubah'] ?? [])->groupBy(fn (array $b) => Pemeriksa::kelompok($b[0]))->sortKeys(),
    ]);
  }

  /** Semua berkas berbahaya menurut hasil terakhir, sebagai berkas JSON. */
  public function unduh(Ekspor $ekspor): Response
  {
    abort_unless((bool) $h = Pemeriksa::hasil(), 404);

    return $ekspor->unduhan($ekspor->berbahaya($h, $this->pemeriksa->semuaBahaya()), 'berkas-berbahaya-' . Ekspor::hari($h['waktu']));
  }

  /** Berkas, halaman depan, dan setelannya. Paket dan rilis Threatwatch punya tombol sendiri: versi(). */
  public function langkah(Request $request): JsonResponse
  {
    $kini = $this->pemeriksa->langkah(self::LANGKAH, Htaccess::letak($request)['folder'], versi: false)
      ?? ['galat' => 'Folder storage/framework/threatwatch tidak bisa ditulis.'];
    $h = ($kini['selesai'] ?? false) ? Pemeriksa::hasil() : null;
    if ($h && ! ($h['galat'] ?? null)) { // galatnya tampil di halamannya sendiri
      $n = fn (int $angka) => number_format($angka, 0, ',', '.');
      $bahaya = Pemeriksa::jumlahBahaya($h);
      $request->session()->flash('threatwatch', "{$n($h['banyak'] ?? 0)} berkas selesai diperiksa. " . ($bahaya ? "{$n($bahaya)} berbahaya, lihat daftarnya." : 'Tidak ada yang berbahaya.'));
    }

    return response()->json($kini);
  }

  /** Periksa celah paket atau rilis Threatwatch saja, tanpa memeriksa berkas. */
  public function versi(string $apa): RedirectResponse
  {
    if (! $this->pemeriksa->versi($apa)) {
      return back()->withErrors(['versi' => ($apa === 'paket' ? 'packagist.org' : 'github.com') . ' tidak bisa dihubungi dari server ini. Coba lagi sebentar lagi.']);
    }
    $k = array_column(PemeriksaKesehatan::daftar(Pemeriksa::luar()), null, 'kunci')[$apa];

    return back()->with('threatwatch', "$k[judul]: " . lcfirst($k['isi']));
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
    ['berkas' => $berkas, 'dilewati' => $dilewati] = $this->pemeriksa->aman(self::dipilih($request));
    if (! $berkas && ! $dilewati) {
      return back()->withErrors(['berkas' => self::TIDAK_ADA]);
    }
    $kembali = $dilewati ? back()->withErrors(['berkas' => "$dilewati berkas berciri webshell tidak ikut ditandai aman. Lihat isinya satu per satu."]) : back();

    return $berkas ? $kembali->with('threatwatch', self::sebut($berkas) . ' ditandai aman. Yang isinya berubah akan muncul lagi.') : $kembali;
  }

  public function hapus(Request $request): RedirectResponse
  {
    ['berkas' => $berkas, 'aplikasi' => $aplikasi, 'terkunci' => $terkunci] = $this->pemeriksa->hapus(self::dipilih($request));
    $galat = array_filter([
      $aplikasi ? self::sebut($aplikasi) . ' bagian dari aplikasinya, jadi tidak dihapus. Unggah lagi berkas aslinya.' : null,
      $terkunci ? self::sebut($terkunci) . ' tidak bisa dihapus karena izin foldernya. Hapus lewat File Manager.' : null,
      $berkas || $aplikasi || $terkunci ? null : self::TIDAK_ADA,
    ]);
    $kembali = $galat ? back()->withErrors(['berkas' => array_values($galat)]) : back();

    return $berkas ? $kembali->with('threatwatch', self::sebut($berkas) . ' dihapus.') : $kembali;
  }

  public function pulihkan(Request $request): RedirectResponse
  {
    $hasil = $this->pemeriksa->pulihkan((string) $request->input('id'));
    if ($hasil === null) {
      return back()->withErrors(['berkas' => 'Salinannya sudah tidak ada, atau sudah dikembalikan.']);
    }
    $kembali = $hasil['gagal'] ? back()->withErrors(['berkas' => "$hasil[gagal] berkas tidak dikembalikan, karena di tempatnya sudah ada berkas lain atau foldernya tidak bisa ditulis. Salinannya tetap ada di storage/framework/threatwatch/terhapus."]) : back();

    return $hasil['kembali'] ? $kembali->with('threatwatch', number_format($hasil['kembali'], 0, ',', '.') . ' berkas dikembalikan ke tempat semula.') : $kembali;
  }

  /** Id temuan yang dipilih, dipisah koma: satu isian saja, karena PHP hanya menerima 1.000 isian per kiriman. @return list<string> */
  private static function dipilih(Request $request): array
  {
    return array_values(array_unique(array_filter(explode(',', (string) $request->input('id')))));
  }

  /** @param  list<string>  $berkas */
  private static function sebut(array $berkas): string
  {
    return count($berkas) === 1 ? $berkas[0] : number_format(count($berkas), 0, ',', '.') . ' berkas';
  }
}
