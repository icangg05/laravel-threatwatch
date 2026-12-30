<?php

namespace Threatwatch;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Cookie;
use Threatwatch\Models\Kunjungan;
use Throwable;

/**
 * Tebakan sandi yang berganti-ganti IP. Batas per IP tidak menahannya, karena setiap IP baru mendapat jatah baru; yang
 * dihitung di sini kegagalan satu nama dari semua IP. Selama nama itu ditebak, hanya perangkat dan jaringan yang sudah
 * dikenal yang boleh mencobanya. Nama yang tidak ada akunnya diperlakukan sama, supaya jawabannya tidak memberi tahu
 * penebak nama mana yang benar.
 */
final class PenjagaAkun
{
  public const ATURAN = 'Akun ditebak dari banyak IP';

  public const PESAN = 'Login sedang dibatasi karena banyak percobaan gagal. Coba lagi nanti, atau masuk dari perangkat yang biasa Anda pakai.';

  /** Satu orang yang lupa sandi mencoba dari satu atau dua jaringan, misalnya wifi lalu data seluler. */
  public const MIN_JARINGAN = 5;

  public const KUKI = 'threatwatch_perangkat';

  private const LAMA_KUKI = 180 * 24 * 60; // menit

  /** Akun yang diingat di satu perangkat; yang paling lama tidak dipakai dibuang. */
  private const MAKS_AKUN = 8;

  /** Notifikasi berikutnya untuk nama yang sama, dalam detik. */
  private const JEDA_KABAR = 6 * 3600;

  public function __construct(
    private Pengaturan $aturan,
    private Penilai $penilai,
    private DaftarBlokir $daftar,
    private Notifikasi $notifikasi,
  ) {}

  /** Percobaan ini harus ditolak sebelum sandinya diperiksa. */
  public function menahan(Request $request, Catatan $c, string $nama): bool
  {
    $batas = (int) $this->aturan->ambil('gagal_akun');
    $nama = self::baku($nama);
    if ($batas < 1 || $nama === '') {
      return false;
    }

    $gagal = fn () => Kunjungan::where('jenis', 'login_gagal')->where('waktu', '>=', now()->subHour())->whereRaw('lower(trim(pengguna)) = ?', [$nama]);
    $n = $gagal()->selectRaw('count(*) as kali, count(distinct jaring) as jaringan')->toBase()->first();
    if ($n->kali < $batas || $n->jaringan < self::MIN_JARINGAN) {
      return false;
    }

    try {
      if ($gagal()->where('aturan', Catatan::SANDI_SALAH)->exists() && Cache::add('threatwatch-akun:' . sha1($nama), 1, self::JEDA_KABAR)) {
        $this->notifikasi->akun($nama, (int) $n->kali, (int) $n->jaringan);
      }
    } catch (Throwable) {
      // Kabar yang gagal tidak boleh membatalkan penahanannya.
    }

    return ! $this->perangkatDikenal($request, $nama) && ! $this->penilai->pernahLogin($c) && ! $this->daftar->putih($c->ip);
  }

  /** Perangkat ini baru saja berhasil login ke akun dengan nama-nama ini (email, username, dan yang diketik). */
  public function kenali(Request $request, ?string ...$nama): void
  {
    $baru = array_map(self::sidik(...), array_filter(array_unique(array_map(fn ($n) => self::baku((string) $n), $nama))));
    if ($baru !== []) {
      $semua = array_slice(array_unique([...$baru, ...self::tersimpan($request)]), 0, self::MAKS_AKUN);
      Cookie::queue(Cookie::make(self::KUKI, implode('.', $semua), self::LAMA_KUKI, httpOnly: true, sameSite: 'lax'));
    }
  }

  private function perangkatDikenal(Request $request, string $nama): bool
  {
    return in_array(self::sidik($nama), self::tersimpan($request), true);
  }

  /** @return list<string> */
  private static function tersimpan(Request $request): array
  {
    $isi = $request->cookie(self::KUKI);

    return is_string($isi) ? array_slice(array_filter(explode('.', $isi), fn ($s) => preg_match('/^[0-9a-f]{40}$/', $s) === 1), 0, self::MAKS_AKUN) : [];
  }

  /** Tidak bisa dibuat tanpa APP_KEY, juga di aplikasi yang tidak mengenkripsi cookie-nya. */
  private static function sidik(string $nama): string
  {
    return substr(hash_hmac('sha256', "threatwatch-perangkat|$nama", (string) config('app.key')), 0, 40);
  }

  private static function baku(string $nama): string
  {
    return mb_strtolower(trim($nama));
  }
}
