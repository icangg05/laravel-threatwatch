<?php

namespace Threatwatch;

use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Builder;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;

/**
 * Isi Lalu lintas sebagai JSON untuk dievaluasi di luar dasbor. Selain catatannya, disertakan aturan yang berlaku, ringkasan,
 * dan daftar blokir, supaya satu berkas itu cukup untuk menilai apakah deteksinya tepat.
 */
final class Ekspor
{
  /** Pilihan cepat banyaknya catatan terbaru, selain semua dan jumlah yang diketik sendiri. */
  public const PILIHAN = [50, 100, 200];

  private const TENTANG = [
    'waktu' => 'waktu kejadian, dengan selisih zona waktunya',
    'jenis' => 'serangan, login_gagal, login_berhasil, tidak_ada (404), diblokir (IP sudah diblokir, ditolak), atau dibatasi (permintaan beruntun)',
    'aturan' => 'pola yang dikenali atau alasan blokirnya',
    'rincian' => 'potongan isi yang cocok dengan pola itu',
    'asal' => 'halaman tempat formnya berada, bila yang dikirim adalah form',
    'pengguna' => 'nama atau email yang dipakai saat login',
    'agen' => 'User-Agent; mudah dikarang, jadi bukan bukti identitas',
    'catatan' => 'Kunjungan biasa tidak dicatat, dan IP yang sudah diblokir dicatat paling banyak sekali semenit. Kolom yang kosong tidak ditulis.',
  ];

  public function __construct(private Pengaturan $aturan) {}

  /**
   * @param  array<string, mixed>  $saringan  saringan yang sedang dipakai, untuk keterangan
   * @param  int|null  $banyak  hanya sekian catatan terbaru; null = semua. Ringkasannya selalu menghitung semua yang cocok.
   */
  public function json(Builder $kueri, array $saringan, ?int $banyak = null): string
  {
    $kelompok = fn (string $kolom) => (object) $kueri->clone()->reorder()->whereNotNull($kolom)->groupBy($kolom)
      ->selectRaw("$kolom as nama, count(*) as n")->orderByDesc('n')->pluck('n', 'nama')->map(fn ($n) => (int) $n)->all();
    $jumlah = $kueri->clone()->count();
    $kepala = [
      'dibuat' => $this->waktu(now()),
      'saringan' => $saringan,
      'jumlah' => ['cocok' => $jumlah, 'disertakan' => min($jumlah, $banyak ?? $jumlah)],
      'arti_kolom' => self::TENTANG,
      'aturan_berlaku' => array_diff_key($this->aturan->semua(), ['telegram' => 1]),
      'per_jenis' => $kelompok('jenis'),
      'per_aturan' => $kelompok('aturan'),
      'per_ip' => $kueri->clone()->reorder()->groupBy('jaring')
        ->selectRaw('jaring, max(ip) as ip, max(negara) as negara, min(waktu) as awal, max(waktu) as waktu, count(*) as n')->orderByDesc('n')->limit(50)->withCasts(['awal' => 'datetime'])->get()
        ->map(fn (Kunjungan $k) => $this->isi(['ip' => $k->ip, 'negara' => $k->negara, 'kali' => (int) $k->n, 'pertama' => $this->waktu($k->awal), 'terakhir' => $this->waktu($k->waktu)]))->all(),
      'sedang_diblokir' => $this->blokir(Blokir::aktif()),
      'usulan_blokir' => $this->blokir(Blokir::where('usulan', true)->whereNull('dilepas_pada')),
    ];
    // Dibaca satu per satu, karena "semua" bisa puluhan ribu catatan.
    $baris = [];
    foreach ($kueri->clone()->when($banyak, fn (Builder $q) => $q->limit($banyak))->cursor() as $k) {
      $baris[] = $this->tulis($this->isi([
        'waktu' => $this->waktu($k->waktu), ...$k->only(['jenis', 'aturan', 'rincian', 'ip', 'negara', 'metode', 'alamat', 'asal', 'status', 'pengguna', 'agen']),
      ]));
    }

    // Satu catatan satu baris: mudah dibaca, dan ukurannya jauh lebih kecil daripada JSON yang dirapikan penuh.
    return "{\n" . collect($kepala)->map(fn ($isi, $nama) => $this->tulis($nama) . ': ' . $this->tulis($isi) . ",\n")->implode('')
      . '"kunjungan": [' . ($baris ? "\n" . implode(",\n", $baris) . "\n" : '') . "]\n}\n";
  }

  private function blokir(Builder $kueri): array
  {
    return $kueri->orderByDesc('id')->limit(500)->get()->map(fn (Blokir $b) => $this->isi([
      'ip' => $b->nama(), 'alasan' => $b->alasan, 'sumber' => $b->sumber, 'sejak' => $this->waktu($b->dibuat_pada), 'sampai' => $b->usulan ? null : ($b->sampai ? $this->waktu($b->sampai) : 'permanen'),
    ]))->all();
  }

  private function isi(array $isi): array
  {
    return array_filter($isi, fn ($nilai) => $nilai !== null);
  }

  private function waktu(CarbonInterface $waktu): string
  {
    return $waktu->copy()->setTimezone(config('threatwatch.zona_waktu'))->toIso8601String();
  }

  private function tulis(mixed $isi): string
  {
    return (string) json_encode($isi, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
  }
}
