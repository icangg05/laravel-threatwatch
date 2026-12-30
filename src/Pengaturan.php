<?php

namespace Threatwatch;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Throwable;

/**
 * Aturan yang berlaku: nilai awal dari config/threatwatch.php, ditimpa nilai yang disimpan dari dasbor. Disimpan di
 * database dan disalin ke satu berkas, supaya setiap kunjungan tidak menambah kueri.
 */
final class Pengaturan
{
  /**
   * Kunci yang mungkin tidak ada di config proyek: telegram memang bukan aturan pemblokiran, sedangkan bertingkat (1.3),
   * langsung (1.5.8), lama_ingat (1.5.10), link terlarang (1.5.14), luar negeri (1.5.15), dan gagal_akun (1.5.19) menyusul, dan config
   * yang sudah disalin ke proyek tidak ikut diperbarui.
   */
  private const LAIN = [
    'telegram' => [], 'bertingkat' => true, 'langsung' => true, 'lama_ingat' => 30 * 86400,
    'link_terlarang' => [], 'lama_blokir_link' => 86400, 'luar_negeri' => false, 'negara_kecuali' => ['ID'], 'lama_blokir_luar' => 86400,
    'gagal_akun' => 10,
  ];

  private ?array $nilai = null;

  public function ambil(string $kunci): mixed
  {
    return $this->semua()[$kunci] ?? null;
  }

  /** @return array<string, mixed> */
  public function semua(): array
  {
    return $this->nilai ??= array_merge($this->awal(), $this->tersimpan());
  }

  public function melindungi(): bool
  {
    return $this->ambil('mode') === 'lindungi';
  }

  /** @param array<string, mixed> $baru */
  public function simpan(array $baru): void
  {
    $baru = array_intersect_key($baru, $this->awal());
    foreach ($baru as $kunci => $nilai) {
      DB::table('threatwatch_pengaturan')->updateOrInsert(['kunci' => $kunci], ['nilai' => json_encode($nilai)]);
    }

    File::delete($this->berkas());
    $this->nilai = null;
  }

  private function awal(): array
  {
    return (array) config('threatwatch.aturan') + self::LAIN;
  }

  private function tersimpan(): array
  {
    if (is_file($this->berkas())) {
      return (array) json_decode((string) @file_get_contents($this->berkas()), true);
    }

    try {
      $nilai = DB::table('threatwatch_pengaturan')->whereIn('kunci', array_keys($this->awal()))->pluck('nilai', 'kunci')->map(fn ($n) => json_decode($n, true))->all();
      Threatwatch::siapkan();
      File::replace($this->berkas(), json_encode((object) $nilai));

      return $nilai;
    } catch (Throwable) {
      return []; // tabel belum ada atau database mati: pakai nilai awal
    }
  }

  private function berkas(): string
  {
    return Threatwatch::folder('pengaturan.json');
  }
}
