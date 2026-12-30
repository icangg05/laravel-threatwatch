<?php

namespace Threatwatch;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;
use Illuminate\Support\Str;
use Throwable;

/**
 * Hal di luar berkas yang membuat situs mudah ditembus: paket bercelah, berkas rahasia yang bisa dibuka, dan setelan yang
 * keliru. Yang perlu bertanya ke luar disimpan oleh Pemeriksa; sisanya dihitung saat halamannya dibuka.
 */
final class PemeriksaKesehatan
{
  /** Berkas yang tidak boleh bisa dibuka dari luar => ciri isinya, supaya halaman biasa tidak dikira berkas itu. */
  private const RAHASIA = [
    '/.env' => '~^\s*(#.*\n\s*)*[A-Z][A-Z0-9_]*\s*=~',
    '/.git/HEAD' => '~^(ref: refs/|[0-9a-f]{40}\s*$)~',
    '/storage/logs/laravel.log' => '~^\[\d{4}-\d\d-\d\d~m',
  ];

  /** Akhir dukungan keamanan tiap versi PHP (php.net/supported-versions). */
  private const PHP = ['8.2' => '2026-12-31', '8.3' => '2027-12-31', '8.4' => '2028-12-31', '8.5' => '2029-12-31'];

  /** Daftar tag lewat jalur git, bukan API-nya: API GitHub dibatasi 60 permintaan per jam, dibagi seluruh situs di hosting yang sama. */
  private const RILIS = 'https://github.com/icangg05/laravel-threatwatch/info/refs?service=git-upload-pack';

  /** Frasa judi di halaman depan yang boleh dilihat semua orang; situs berita bisa memuat satu atau dua di judulnya. */
  private const MAKS_JUDI = 2;

  /** unggahanTerkunci() membuka situsnya paling banyak sekian kali. */
  private const UJI_UNGGAHAN = 3;

  private const GOOGLE = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

  private const PERAMBAN = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36';

  public function __construct(private Htaccess $htaccess) {}

  /**
   * Buka situsnya sendiri dari luar. Yang disimpulkan hanya yang terbukti: situs yang sedang galat bukan situs yang aman, dan
   * bukan juga situs yang terbuka.
   *
   * @return array{terbuka: list<string>, unggahan: ?bool}|null null = tidak bisa dibuka dari sini
   */
  public function situs(): ?array
  {
    if (! $this->htaccess->tanya(kali: 1)) {
      return null;
    }

    $terbuka = [];
    foreach (self::RAHASIA as $alamat => $ciri) {
      $jawab = $this->htaccess->intip($alamat);
      if (($jawab === null || $jawab['status'] >= 500) && ! $this->htaccess->tanya(kali: 1)) {
        return $terbuka === [] ? null : ['terbuka' => $terbuka, 'unggahan' => null]; // situsnya berhenti menjawab di tengah pemeriksaan
      }
      if ($jawab && $jawab['status'] === 200 && ! $jawab['laravel'] && preg_match($ciri, $jawab['isi'])) {
        $terbuka[] = $alamat;
      }
    }

    return ['terbuka' => $terbuka, 'unggahan' => $this->unggahanTerkunci()];
  }

  /**
   * Skrip di folder unggahan ditolak server web? Sebelum memperingatkan, dicoba beberapa kali: .htaccess atau paketnya bisa
   * sedang diganti.
   *
   * @return bool|null null = dijawab galat, jadi tidak bisa dipastikan
   */
  private function unggahanTerkunci(): ?bool
  {
    for ($kali = 0; $kali < self::UJI_UNGGAHAN; $kali++) {
      $kali > 0 && Sleep::for(2)->seconds();
      $jawab = $this->htaccess->intip('/storage/uji-' . Str::lower(Str::random(12)) . '.php');
      if ($jawab['ditolak'] ?? false) {
        return true;
      }
    }

    // Berkasnya memang tidak ada. Dijawab begitu, oleh Laravel atau server webnya, berarti permintaannya tidak ditolak.
    return $jawab && ($jawab['laravel'] || $jawab['status'] === 404) ? false : null;
  }

  /**
   * Sisipan judi di halaman depan. Penyusup biasanya hanya menampilkannya kepada Google, jadi halamannya dibuka dua kali.
   *
   * @return array{frasa: list<string>, tersembunyi: bool}|null null = bersih, atau tidak bisa dibuka dari sini
   */
  public function halamanDepan(): ?array
  {
    $google = PemeriksaBerkas::judi((string) $this->htaccess->halamanDepan(self::GOOGLE));
    if (count($google) < 2) {
      return null;
    }
    $biasa = PemeriksaBerkas::judi((string) $this->htaccess->halamanDepan(self::PERAMBAN));
    $tersembunyi = array_diff($google, $biasa) !== [];

    return $tersembunyi || count($google) > self::MAKS_JUDI ? ['frasa' => array_slice($google, 0, 10), 'tersembunyi' => $tersembunyi] : null;
  }

  /** Rilis Threatwatch terbaru; null bila tidak bisa ditanyakan. @return array{versi: string, commit: string}|null */
  public static function rilis(): ?array
  {
    try {
      $isi = Http::connectTimeout(3)->timeout(8)->retry(2, 500, throw: false)->withHeaders(['User-Agent' => 'laravel-threatwatch'])->get(self::RILIS)->body();
    } catch (Throwable) {
      return null;
    }

    // Tag yang diberi catatan muncul dua kali; commit-nya di baris kedua, yang berakhiran ^{}.
    preg_match_all('~([0-9a-f]{40}) refs/tags/v(\d+\.\d+\.\d+)(?:\^\{\})?$~m', $isi, $m, PREG_SET_ORDER);
    $commit = array_column($m, 1, 2);
    uksort($commit, version_compare(...));
    $versi = array_key_last($commit);

    return $versi === null ? null : ['versi' => $versi, 'commit' => $commit[$versi]];
  }

  /**
   * Semua hasil untuk ditampilkan.
   *
   * @param  array  $s  yang disimpan Pemeriksa: situs, paket, rilis (kuncinya tidak ada = belum pernah diperiksa)
   * @param  string|null  $host  domain yang sedang dibuka, untuk dibandingkan dengan APP_URL
   * @return list<array{kunci: string, keadaan: string, judul: string, isi: string}> keadaan: baik | ingat | buruk | tanya
   */
  public static function daftar(array $s, ?string $host = null): array
  {
    $hasil = [];
    $tambah = function (string $kunci, string $keadaan, string $judul, string $isi) use (&$hasil) {
      $hasil[] = compact('kunci', 'keadaan', 'judul', 'isi');
    };

    $paket = $s['paket'] ?? null;
    $tinggi = count(array_filter($paket['paket'] ?? [], fn ($p) => $p['tingkat'] === 3));
    $n = count($paket['paket'] ?? []);
    match (true) {
      $paket === null => $tambah('paket', 'tanya', 'Laravel dan paket PHP', self::belum($s, 'paket', 'packagist.org tidak bisa dihubungi dari server ini.')),
      $n === 0 => $tambah('paket', 'baik', 'Laravel dan paket PHP', "Tidak ada celah yang diumumkan untuk {$paket['diperiksa']} paket yang terpasang."),
      default => $tambah('paket', $tinggi ? 'buruk' : 'ingat', 'Laravel dan paket PHP', "$n dari {$paket['diperiksa']} paket punya celah yang sudah diumumkan" . ($tinggi ? ", $tinggi di antaranya tingkat tinggi." : '.')),
    };

    $situs = $s['situs'] ?? null;
    match (true) {
      $situs === null => $tambah('rahasia', 'tanya', 'Berkas rahasia', self::belum($s, 'situs', 'situs ini tidak bisa dibuka dari servernya sendiri.')),
      $situs['terbuka'] !== [] => $tambah('rahasia', 'buruk', 'Berkas rahasia', implode(', ', $situs['terbuka']) . ' bisa dibuka siapa saja. Tutup sekarang, lalu ganti semua sandi dan kunci di dalamnya.'),
      default => $tambah('rahasia', 'baik', 'Berkas rahasia', '.env, .git, dan log tidak bisa dibuka dari luar.'),
    };
    match ($situs['unggahan'] ?? null) {
      true => $tambah('unggahan', 'baik', 'Folder unggahan', 'Skrip yang lolos terunggah tidak bisa dijalankan.'),
      false => $tambah('unggahan', 'ingat', 'Folder unggahan', 'Skrip yang lolos terunggah masih bisa dijalankan.'),
      default => $tambah('unggahan', 'tanya', 'Folder unggahan', $situs !== null ? 'Belum bisa dipastikan: jawaban situs ini tidak jelas saat diuji. Periksa lagi nanti.'
        : self::belum($s, 'situs', 'situs ini tidak bisa dibuka dari servernya sendiri.')),
    };

    $lokal = app()->environment('local');
    match (true) {
      (bool) config('app.debug') && ! $lokal => $tambah('debug', 'buruk', 'APP_DEBUG', 'Menyala. Halaman galat memperlihatkan isi kode dan setelan kepada pengunjung. Isi APP_DEBUG=false di .env.'),
      (bool) config('app.debug') => $tambah('debug', 'baik', 'APP_DEBUG', 'Menyala, wajar untuk komputer lokal. Di server harus false.'),
      default => $tambah('debug', 'baik', 'APP_DEBUG', 'Mati, jadi rincian galat tidak terlihat pengunjung.'),
    };

    $alamat = strtolower((string) parse_url((string) config('app.url'), PHP_URL_HOST));
    if ($host !== null && preg_replace('~^www\.~', '', $alamat) !== preg_replace('~^www\.~', '', strtolower($host))) {
      $tambah('alamat', 'ingat', 'APP_URL', 'Berisi ' . ($alamat ?: 'kosong') . ", padahal situs ini dibuka di $host. Notifikasi dan link login memakai APP_URL.");
    }

    $versi = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
    $akhir = isset(self::PHP[$versi]) ? Carbon::parse(self::PHP[$versi])->endOfDay() : null;
    $tanggal = $akhir?->locale('id')->translatedFormat('j F Y');
    $php = "PHP $versi." . PHP_RELEASE_VERSION; // bukan PHP_VERSION: di sebagian server ada tambahan seperti 8.3.6-0ubuntu0.24
    match (true) {
      $akhir?->isPast() => $tambah('php', 'ingat', $php, "Tidak lagi mendapat perbaikan keamanan sejak $tanggal. Minta versi yang lebih baru ke pengelola server."),
      $akhir?->lt(now()->addDays(90)) => $tambah('php', 'ingat', $php, "Perbaikan keamanannya berakhir $tanggal. Siapkan pindah ke versi yang lebih baru."),
      default => $tambah('php', 'baik', $php, $akhir ? "Masih mendapat perbaikan keamanan sampai $tanggal." : 'Masih mendapat perbaikan keamanan.'),
    };

    $rilis = $s['rilis'] ?? null;
    match (true) {
      $rilis === null => $tambah('rilis', 'tanya', 'Threatwatch ' . Threatwatch::VERSI, self::belum($s, 'rilis', 'github.com tidak bisa dihubungi dari server ini.')),
      version_compare($rilis, Threatwatch::VERSI, '>') => $tambah('rilis', 'ingat', 'Threatwatch ' . Threatwatch::VERSI, "Versi $rilis sudah tersedia."),
      default => $tambah('rilis', 'baik', 'Threatwatch ' . Threatwatch::VERSI, 'Sudah versi terbaru.'),
    };

    return $hasil;
  }

  private static function belum(array $s, string $kunci, string $sebab): string
  {
    return array_key_exists($kunci, $s) ? "Belum bisa diperiksa: $sebab" : 'Belum diperiksa.';
  }
}
