<?php

namespace Threatwatch;

use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\Response;
use Illuminate\Support\Carbon;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;

/**
 * Isi Log Keamanan dan berkas berbahaya sebagai JSON untuk dievaluasi di luar dasbor. Selain isinya, disertakan keterangan dan
 * ringkasannya (untuk Log Keamanan juga aturan yang berlaku dan daftar blokir), supaya satu berkas itu cukup untuk menilai
 * apakah deteksinya tepat.
 */
final class Ekspor
{
  /** Pilihan cepat banyaknya catatan terbaru, selain semua dan jumlah yang diketik sendiri. */
  public const PILIHAN = [50, 100, 200];

  private const TENTANG = [
    'waktu' => 'waktu kejadian, dengan selisih zona waktunya',
    'jenis' => 'serangan, login_gagal, login_berhasil, tidak_ada (404), diblokir (IP sudah diblokir, ditolak), atau dibatasi (permintaan beruntun, atau login yang ditahan)',
    'aturan' => 'pola yang dikenali, alasan blokirnya, atau keterangan singkat kejadiannya',
    'rincian' => 'potongan isi yang cocok dengan pola itu',
    'negara' => 'menurut Cloudflare; T1 = jaringan Tor, kosong = tidak diketahui',
    'asal' => 'halaman tempat formnya berada, bila yang dikirim adalah form',
    'pengguna' => 'nama atau email yang dipakai saat login',
    'agen' => 'User-Agent; mudah dikarang, jadi bukan bukti identitas',
    'catatan' => 'Kunjungan biasa tidak dicatat, dan IP yang sudah diblokir dicatat paling banyak sekali semenit. Kolom yang kosong tidak ditulis.',
  ];

  private const TENTANG_BERKAS = [
    'berkas' => 'letaknya, dari folder proyek atau folder website',
    'jenis' => 'lihat arti_jenis',
    'cuplikan' => 'potongan isi yang cocok; untuk skrip asing dan skrip di folder unggahan, awal isinya',
    'berubah' => 'kapan isinya terakhir ditaruh di server ini, dengan selisih zona waktunya',
    'ukuran' => 'dalam byte',
    'bisa_dihapus' => 'false = bagian dari aplikasinya, jadi unggah lagi berkas aslinya',
    'catatan' => 'Yang paling gawat lebih dulu. Yang sudah ditandai aman tidak ikut. Kolom yang kosong tidak ditulis.',
  ];

  public function __construct(private Pengaturan $aturan) {}

  /** Jawaban yang disimpan peramban sebagai threatwatch-$nama.json. */
  public function unduhan(string $isi, string $nama): Response
  {
    return response($isi, 200, ['Content-Type' => 'application/json; charset=UTF-8', 'Content-Disposition' => "attachment; filename=\"threatwatch-$nama.json\""]);
  }

  /** Tanggal sebuah waktu pemeriksaan, untuk nama berkasnya. */
  public static function hari(int $waktu): string
  {
    return Carbon::createFromTimestamp($waktu, config('threatwatch.zona_waktu'))->toDateString();
  }

  /**
   * @param  array  $h  hasil pemeriksaan terakhir
   * @param  list<array>  $temuan  semua temuannya, lihat Pemeriksa::semuaBahaya()
   */
  public function berbahaya(array $h, array $temuan): string
  {
    $temuan = collect($temuan);

    return $this->rakit([
      'dibuat' => $this->waktu(now()),
      'versi_threatwatch' => Threatwatch::VERSI,
      'diperiksa' => $this->isi(['waktu' => $this->waktu(Carbon::createFromTimestamp($h['waktu'])), 'berkas' => $h['banyak'], 'galat' => $h['galat'] ?? null]),
      'jumlah' => $temuan->count(),
      'arti_kolom' => self::TENTANG_BERKAS,
      'arti_jenis' => PemeriksaBerkas::LABEL,
      'per_jenis' => (object) $temuan->countBy('jenis')->all(),
      'per_folder' => (object) $temuan->where('id', '!=', 'halaman')->countBy(fn (array $b) => Pemeriksa::kelompok($b['berkas']))->sortDesc()->take(100)->all(),
      'tidak_diperiksa' => array_map(fn (array $d) => ['folder' => $d[0], 'sebab' => $d[1]], $h['dilewati'] ?? []),
      'situs_lain' => array_map(fn (array $d) => ['folder' => $d[0], 'aplikasi' => $d[1]], $h['situs'] ?? []),
    ], 'berbahaya', $temuan->map(fn (array $b) => $this->tulis($this->isi([
      'berkas' => $b['berkas'], 'jenis' => $b['jenis'], 'cuplikan' => $b['cuplikan'] === '' ? null : $b['cuplikan'],
      'berubah' => $b['waktu'] ? $this->waktu(Carbon::createFromTimestamp($b['waktu'])) : null, 'ukuran' => $b['ukuran'] ?? null, 'bisa_dihapus' => $b['hapus'],
    ])))->all());
  }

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
        'waktu' => $this->waktu($k->waktu), 'jenis' => $k->jenis, 'aturan' => $k->alasan(), ...$k->only(['rincian', 'ip', 'negara', 'metode', 'alamat', 'asal', 'status', 'pengguna', 'agen']),
      ]));
    }

    return $this->rakit($kepala, 'kunjungan', $baris);
  }

  /**
   * Satu catatan satu baris: mudah dibaca, dan ukurannya jauh lebih kecil daripada JSON yang dirapikan penuh.
   *
   * @param  array<string, mixed>  $kepala
   * @param  list<string>  $baris  isi $nama, sudah berupa JSON
   */
  private function rakit(array $kepala, string $nama, array $baris): string
  {
    return "{\n" . collect($kepala)->map(fn ($isi, $kunci) => $this->tulis($kunci) . ': ' . $this->tulis($isi) . ",\n")->implode('')
      . $this->tulis($nama) . ': [' . ($baris ? "\n" . implode(",\n", $baris) . "\n" : '') . "]\n}\n";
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
