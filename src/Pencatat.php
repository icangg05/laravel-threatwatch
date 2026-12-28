<?php

namespace Threatwatch;

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Threatwatch\Models\Kunjungan;

/** Menulis satu baris Log Keamanan untuk sebuah kejadian, dan membuang catatan yang sudah tua. Kunjungan biasa tidak dicatat. */
final class Pencatat
{
  /** Nilai isian yang disamarkan di alamat (tautan atur ulang sandi, token, dsb.). */
  private const RAHASIA = '~([?&;](?:[^=&]*(?:pass|sandi|token|secret|signature|key|code)[^=&]*)=)[^&]*~i';

  public function __construct(private Penghitung $hitung) {}

  public function catat(Request $request, Response $respons, Catatan $catatan): ?Kunjungan
  {
    if ($catatan->jenis === null) {
      return null;
    }

    // IP yang terus mencoba setelah ditolak cukup sebaris per menit, supaya banjir permintaan tidak ikut membanjiri tabel.
    if (in_array($catatan->jenis, ['diblokir', 'dibatasi'], true) && $this->hitung->tambah("catat-{$catatan->jenis}", $catatan->jaring) > 1) {
      return null;
    }

    $dasbor = trim((string) config('threatwatch.alamat'), '/');
    $negara = (string) $request->headers->get('CF-IPCountry');
    $alamat = $request->is("$dasbor/*") ? TautanMasuk::samarkan($request->getRequestUri()) : $request->getRequestUri();

    $kunjungan = Kunjungan::create([
      'waktu' => now(),
      'ip' => $catatan->ip,
      'jaring' => $catatan->jaring,
      'negara' => preg_match('/^[A-Z]{2}$/', $negara) && ! in_array($negara, ['XX', 'T1'], true) ? $negara : null,
      'metode' => substr($request->getRealMethod(), 0, 10),
      'alamat' => $this->potong(preg_replace(self::RAHASIA, '$1***', $alamat), 500),
      'asal' => $this->potong($this->asal($request, $dasbor), 255),
      'status' => $respons->getStatusCode(),
      'jenis' => $catatan->jenis,
      'aturan' => $this->potong($catatan->aturan, 100),
      'rincian' => $this->potong($catatan->rincian, 300),
      'pengguna' => $this->potong($catatan->pengguna, 150),
      'agen' => $this->potong($request->userAgent(), 255),
    ]);

    if (random_int(1, 200) === 1) {
      $this->bersihkan();
    }

    return $kunjungan;
  }

  /**
   * Halaman tempat formnya berada. Kiriman Livewire selalu ke satu alamat yang sama, tetapi datanya menyebut halamannya;
   * form biasa dilihat dari Referer. Keduanya bisa dipalsukan pengirim, jadi hanya untuk keterangan di dasbor.
   */
  private function asal(Request $request, string $dasbor): ?string
  {
    if ($request->isMethodSafe()) {
      return null;
    }

    $livewire = $request->isJson() ? $request->json('components.0.snapshot') : null;
    $jalur = is_string($livewire) ? json_decode($livewire, true)['memo']['path'] ?? null : null;
    if (! is_string($jalur)) {
      $rujukan = parse_url((string) $request->headers->get('referer'));
      if (($rujukan['host'] ?? null) !== $request->getHost()) {
        return null;
      }
      $jalur = $rujukan['path'] ?? '/';
    }

    $jalur = '/' . ltrim($jalur, '/');

    return match (true) {
      $jalur === $request->getPathInfo() => null,
      str_starts_with($jalur, "/$dasbor/") => TautanMasuk::samarkan($jalur),
      default => $jalur,
    };
  }

  public function bersihkan(): void
  {
    Kunjungan::where('waktu', '<', now()->subDays((int) config('threatwatch.simpan_hari')))->limit(5000)->delete();
    $batas = (int) Kunjungan::max('id') - (int) config('threatwatch.simpan_baris');
    if ($batas > 0) {
      Kunjungan::where('id', '<=', $batas)->limit(5000)->delete();
    }
  }

  private function potong(?string $teks, int $panjang): ?string
  {
    return $teks === null ? null : mb_substr(mb_scrub($teks), 0, $panjang);
  }
}
