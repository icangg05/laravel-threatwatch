<?php

namespace Threatwatch;

use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\Response;
use Threatwatch\Models\Kunjungan;

/** Menulis satu baris Lalu lintas untuk sebuah permintaan, dan membuang catatan yang sudah tua. */
final class Pencatat
{
  /** Nilai isian yang disamarkan di alamat (tautan atur ulang sandi, token, dsb.). */
  private const RAHASIA = '~([?&;](?:[^=&]*(?:pass|sandi|token|secret|signature|key|code)[^=&]*)=)[^&]*~i';

  public function __construct(private Penghitung $hitung) {}

  public function catat(Request $request, Response $respons, Catatan $catatan): void
  {
    $dasbor = trim((string) config('threatwatch.alamat'), '/');
    if ($catatan->jenis === null && ($request->is($dasbor, "$dasbor/*", ...(array) config('threatwatch.jangan_catat'))
      || Str::contains((string) $request->userAgent(), (array) config('threatwatch.jangan_catat_agen')))) {
      return;
    }

    // IP yang terus mencoba setelah ditolak cukup sebaris per menit, supaya banjir permintaan tidak ikut membanjiri tabel.
    if (in_array($catatan->jenis, ['diblokir', 'dibatasi'], true) && $this->hitung->tambah("catat-{$catatan->jenis}", $catatan->jaring) > 1) {
      return;
    }

    $negara = (string) $request->headers->get('CF-IPCountry');

    Kunjungan::create([
      'waktu' => now(),
      'ip' => $catatan->ip,
      'jaring' => $catatan->jaring,
      'negara' => preg_match('/^[A-Z]{2}$/', $negara) && ! in_array($negara, ['XX', 'T1'], true) ? $negara : null,
      'metode' => substr($request->getRealMethod(), 0, 10),
      'alamat' => $this->potong(preg_replace(self::RAHASIA, '$1***', $request->getRequestUri()), 500),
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
