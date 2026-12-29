<?php

namespace Threatwatch;

use Illuminate\Http\Client\Response as Jawaban;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Blok Threatwatch di .htaccess: mencari foldernya, memasang bloknya dengan alamat yang benar, dan membuktikan bahwa Apache
 * memang menolak IP yang diblokir. Folder website tidak selalu folder public proyek (mis. domain cPanel di public_html, dan
 * proyeknya di folder lain), dan letaknya hanya diketahui server web. Karena itu terminal menanyakannya dengan membuka
 * situsnya sendiri; dasbor mengetahuinya dari permintaannya sendiri.
 */
final class Htaccess
{
  /** Keadaan yang perlu dibereskan. */
  public const PESAN = [
    'belum' => 'Blok Threatwatch belum ada di %s, jadi IP yang diblokir masih bisa membukanya.',
    'salah' => 'Blok Threatwatch di %s salah alamat, jadi IP yang diblokir masih bisa membukanya.',
    'lama' => 'Blok Threatwatch di %s masih versi lama, jadi skrip yang lolos ke folder unggahan masih bisa dijalankan.',
    'cloudflare' => 'Apache melihat IP Cloudflare, bukan IP pengunjung, jadi IP yang diblokir masih bisa membuka halaman cache. Minta pengelola server mengaktifkan mod_remoteip.',
  ];

  private const POLA = '~# BEGIN Threatwatch\b.*?# END Threatwatch\b~s';

  /** Awal aturan yang mengunci folder unggahan; blok sebelum versi 1.5 belum memuatnya. */
  private const KUNCI_UNGGAHAN = 'RewriteRule ^(.+/)?(storage|uploads?)/';

  private const TANYA = 'X-Threatwatch-Letak';

  private const TANDA = 'X-Threatwatch-Tanda';

  /** Rahasia sekali pakai untuk bertanya, paling lama berlaku segini detik. */
  private const UMUR = 120;

  /** tanya() mengulang jawaban 403 sampai sekian kali di tiap jalan. */
  private const ULANG_403 = 6;

  /** terbukti() membuka situsnya paling banyak sekian kali. */
  private const UJI = 10;

  private ?string $kunci = null;

  /** Kenapa tanya() terakhir tidak mendapat jawaban; null = dijawab, atau tidak ada yang dicoba. */
  private ?string $sebab = null;

  /** @var array<int, mixed>|null pilihan cURL yang terakhir berhasil membuka situsnya */
  private ?array $jalan = null;

  /**
   * Letak situs ini menurut server web. `folder` = tempat .htaccess-nya: folder index.php yang dibuka pengunjung, atau
   * folder domainnya bila seluruh proyek ditaruh di sana. `akar` = document root, `ip` = IP pengirim di mata server web.
   *
   * @return array{folder: string, akar: string, ip: string, apache: bool}
   */
  public static function letak(Request $request): array
  {
    $akar = (string) $request->server('DOCUMENT_ROOT');
    $folder = dirname((string) $request->server('SCRIPT_FILENAME'));

    return [
      'folder' => match (true) {
        $akar !== '' && self::sama($akar, base_path()) => $akar,
        is_file("$folder/index.php") => $folder,
        default => public_path(),
      },
      'akar' => $akar,
      'ip' => (string) $request->server('REMOTE_ADDR'),
      'apache' => preg_match('/apache|litespeed/i', (string) $request->server('SERVER_SOFTWARE')) === 1,
    ];
  }

  /** Jawaban untuk threatwatch:install yang sedang bertanya; null = permintaan biasa. Rahasianya sendiri tidak pernah dikirim. */
  public static function jawab(Request $request): ?Response
  {
    if (! $tanya = $request->headers->get(self::TANYA)) {
      return null;
    }

    // Tanpa sidik di namanya: ditulis pekerja pembaruan dari versi sebelum 1.5.8, yang menukar paket ini ke versi sekarang.
    $berkas = preg_match('/^[0-9a-f]{64}$/', $tanya) && is_file($ini = Threatwatch::folder("letak-$tanya")) ? $ini : Threatwatch::folder('letak');
    $kunci = is_file($berkas) && time() - (int) @filemtime($berkas) <= self::UMUR ? (string) @file_get_contents($berkas) : '';
    if ($kunci === '' || ! hash_equals(hash('sha256', $kunci), $tanya)) {
      return null;
    }

    // Banyak hosting mengalihkan penolakannya ke halaman galat sendiri (cPanel: /403.shtml). Bila berkasnya tidak ada, yang
    // menjawab Laravel, padahal Apache sudah menolak permintaan aslinya.
    $isi = json_encode(self::letak($request) + ['ditolak' => (int) $request->server('REDIRECT_STATUS') === 403], JSON_UNESCAPED_SLASHES);

    return response($isi, 200, ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store', self::TANDA => hash_hmac('sha256', $isi, $kunci)]);
  }

  /** baik | belum (tidak ada bloknya) | salah (alamat atau letaknya keliru) | lama (belum mengunci folder unggahan) | cloudflare (Apache tidak melihat IP pengunjung) */
  public static function keadaan(array $letak): string
  {
    $isi = (string) @file_get_contents("{$letak['folder']}/.htaccess");

    return match (true) {
      ! $letak['apache'] => 'baik', // server web lain tidak membaca .htaccess
      ! preg_match(self::POLA, $isi, $blok) => 'belum',
      self::adaAturan(strstr($isi, $blok[0], true)) || ! self::menuju($blok[0], $letak['akar']) => 'salah',
      ! str_contains($blok[0], self::KUNCI_UNGGAHAN) => 'lama',
      AlamatIp::cloudflare($letak['ip']) => 'cloudflare',
      default => 'baik',
    };
  }

  /** Bertanya ke situsnya sendiri, paling banyak $kali; null bila tidak bisa dibuka dari sini. */
  public function tanya(int $kali = 3): ?array
  {
    $this->sebab = null;
    $berkas = $this->tandai();
    try {
      // Sesudah kodenya diganti, PHP di web bisa memakai yang lama beberapa detik lagi. Karena itu diulang selama ada jawaban.
      for ($i = 0, $dijawab = true; $i < $kali && $dijawab; $i++) {
        $i > 0 && Sleep::for(2)->seconds();
        $dijawab = false;
        foreach ($this->jalan === null ? $this->jalanMungkin() : [$this->jalan] as $jalan) {
          // IP keluar server bisa berganti-ganti, dan hanya salah satunya yang ditolak.
          for ($ulang = 1; ($jawab = $this->buka($jalan))?->status() === 403 && $ulang < self::ULANG_403; $ulang++) {
            Sleep::for(200)->milliseconds();
          }
          if ($letak = $this->sah($jawab)) {
            [$this->jalan, $this->sebab] = [$jalan, null];

            return $letak;
          }
          $this->sebab ??= $jawab ? "dijawab {$jawab->status()}" : 'tidak dijawab'; // jalan pertama = alamat resminya
          $dijawab = $dijawab || $jawab !== null;
        }
      }
    } finally {
      File::delete($berkas);
    }

    return null;
  }

  /** Kenapa tanya() tidak mendapat jawaban, untuk ditulis di pesan galat. */
  public function sebab(): ?string
  {
    return $this->sebab;
  }

  /** Jalan yang dipakai tanya() untuk membuka situsnya, sebagai CURLOPT_CONNECT_TO; null = lewat alamat resminya. @return list<string>|null */
  public function sambung(): ?array
  {
    return $this->jalan[CURLOPT_CONNECT_TO] ?? null;
  }

  /**
   * Tulis bloknya di sebuah folder. Bila situsnya bisa dibuka dari sini (sudah tanya()), hasilnya langsung dicoba, dan
   * .htaccess yang lama dikembalikan bila situsnya menjadi galat.
   *
   * @param  string|null  $akar  document root; null = tidak diketahui, dipakai alamat relatif yang umum
   * @return array{hasil: string, cadangan: ?string} hasil: tidak-ada | sama | terkunci | jalur | dibatalkan | ditambah | diperbarui
   */
  public function pasang(string $folder, ?string $akar): array
  {
    $berkas = "$folder/.htaccess";
    $selesai = fn (string $hasil, ?string $cadangan = null) => compact('hasil', 'cadangan');
    if (! is_file($berkas)) {
      return $selesai('tidak-ada');
    }

    $lama = File::get($berkas);
    $ada = preg_match(self::POLA, $lama, $cocok) === 1;
    // Letaknya tidak diketahui, tetapi alamat lengkap yang sudah benar tidak boleh kembali menjadi relatif.
    $lengkap = $akar === null && $ada && self::menuju(str_replace('%{DOCUMENT_ROOT}', '?', $cocok[0]), '');
    if (! $blok = self::blok($akar, $lengkap)) {
      return $selesai('jalur');
    }

    $atas = $ada ? strstr($lama, $cocok[0], true) : '';
    $baru = match (true) {
      ! $ada => "$blok\n\n$lama",
      self::adaAturan($atas) => "$blok\n\n" . $atas . ltrim(substr($lama, strlen($atas . $cocok[0]))),
      default => $atas . $blok . substr($lama, strlen($atas . $cocok[0])),
    };
    if ($baru === $lama) {
      return $selesai('sama');
    }
    if (! is_writable($berkas)) {
      return $selesai('terkunci');
    }

    Threatwatch::siapkan();
    File::put($cadangan = Threatwatch::folder('htaccess-lama-' . now()->format('Ymd-His-v')), $lama);
    File::put($berkas, $baru, true);

    if ($this->jalan !== null && ! $this->sehat()) {
      File::put($berkas, $lama, true);

      return $selesai('dibatalkan', $cadangan);
    }

    return $selesai($ada ? 'diperbarui' : 'ditambah', $cadangan);
  }

  /** @param  array{hasil: string, cadangan: ?string}  $hasil  jawaban pasang() */
  public static function pesan(string $berkas, array $hasil): string
  {
    return match ($hasil['hasil']) {
      'sama' => "Blok Threatwatch di $berkas sudah benar.",
      'ditambah' => "Blok Threatwatch ditambahkan di paling atas $berkas.",
      'diperbarui' => "Blok Threatwatch di $berkas diperbarui.",
      'tidak-ada' => "$berkas tidak ada (bukan Apache?). IP yang diblokir tetap ditolak lewat PHP.",
      'terkunci' => "$berkas tidak bisa ditulis. Ubah izinnya, lalu jalankan lagi: php artisan threatwatch:install --force",
      'jalur' => 'Alamat ' . storage_path() . ' memuat spasi atau tanda khusus, jadi tidak aman ditulis di .htaccess. IP yang diblokir tetap ditolak lewat PHP.',
      'dibatalkan' => "Situsnya galat setelah $berkas diubah, jadi isinya sudah dikembalikan seperti semula. IP yang diblokir tetap ditolak lewat PHP.",
    };
  }

  /**
   * Apakah Apache benar-benar menolak IP yang diblokir? IP server ini sendiri diblokir sekejap, lalu situsnya dibuka: 403
   * berarti ditolak Apache, sedangkan jawaban dari jawab() berarti permintaannya lolos sampai ke Laravel.
   *
   * Server yang punya beberapa jalur internet bisa memakai IP lain setiap kali membuka situsnya. Lolos dengan IP lain bukan
   * bukti apa-apa, jadi IP itu ikut diblokir dan dicoba lagi, sampai ada IP yang terpakai dua kali.
   *
   * @param  array  $letak  jawaban tanya()
   * @return bool|null null = tidak bisa dipastikan dari sini
   */
  public function terbukti(array $letak): ?bool
  {
    if ($this->jalan === null) {
      return null;
    }

    Threatwatch::siapkan('blokir');
    [$diuji, $dibuat, $diam] = [[], [], 0];
    try {
      for ($kali = 0; $kali < self::UJI && $diam < 2; $kali++) {
        $ip = AlamatIp::baku($letak['ip']);
        if ($ip === null || AlamatIp::cloudflare($ip)) {
          return false;
        }
        $diuji[] = $ip;
        if (! is_file($blokir = Threatwatch::folder("blokir/$ip"))) { // sudah ada = memang sedang diblokir, jangan dihapus
          $dibuat[] = $blokir;
          File::put($blokir, json_encode(['ip' => $ip, 'sampai' => time() + 60, 'alasan' => 'Uji pemasangan']), true);
        }

        $jawab = $this->coba();
        if ($jawab?->status() === 403) {
          return true;
        }
        if (! $lolos = $this->sah($jawab)) {
          $diam++;
        } elseif (in_array(AlamatIp::baku($lolos['ip']), $diuji, true)) {
          return false;
        } else {
          $letak = $lolos;
        }
      }

      return null;
    } finally {
      File::delete($dibuat);
    }
  }

  /**
   * Buka sebuah alamat di situs ini sendiri, setelah tanya() berhasil. `laravel` = dijawab Laravel, jadi server web tidak
   * mengirim berkasnya. `ditolak` = ditolak server web, langsung atau lewat halaman galat hosting.
   *
   * @return array{status: int, laravel: bool, ditolak: bool, isi: string}|null null = tidak menjawab, atau yang menjawab pemeriksaan bot Cloudflare
   */
  public function intip(string $alamat): ?array
  {
    $jawab = $this->jalan === null ? null : $this->coba($alamat);

    if ($jawab === null || $jawab->header('cf-mitigated') !== '') {
      return null;
    }
    $sah = $this->sah($jawab);

    return ['status' => $jawab->status(), 'laravel' => $sah !== null, 'ditolak' => $jawab->status() === 403 || ($sah['ditolak'] ?? false), 'isi' => substr($jawab->body(), 0, 4096)];
  }

  /** Isi halaman depan seperti yang dilihat pengunjung dengan peramban ini; null bila tidak bisa dibuka dari sini. */
  public function halamanDepan(string $agen): ?string
  {
    foreach ($this->jalan === null ? $this->jalanMungkin() : array_unique([[], $this->jalan], SORT_REGULAR) as $jalan) {
      try {
        $jawab = Http::withoutVerifying()->connectTimeout(3)->timeout(10)->withOptions(['curl' => $jalan])
          ->withHeaders(['User-Agent' => $agen, 'Accept' => 'text/html'])->get(rtrim((string) config('app.url'), '/') . '/');
        if ($jawab->status() === 200) {
          return $jawab->body();
        }
      } catch (Throwable) {
      }
    }

    return null;
  }

  /** Blok untuk document root ini (`lengkap` = selalu dengan alamat lengkap); null bila alamat foldernya memuat tanda yang tidak aman ditulis di .htaccess. */
  private static function blok(?string $akar, bool $lengkap = false): ?string
  {
    $blok = trim(File::get(__DIR__ . '/../stubs/htaccess.txt'));
    if (! $lengkap && ((string) $akar === '' || self::menuju($blok, $akar))) {
      return $blok;
    }

    $simpanan = str_replace('\\', '/', realpath(storage_path()) ?: storage_path());

    return preg_match('~^[\w./:@+-]+$~', $simpanan) ? str_replace('%{DOCUMENT_ROOT}/../storage', $simpanan, $blok) : null;
  }

  /** Apakah salah satu alamat di blok ini memang folder storage aplikasi ini? */
  private static function menuju(string $blok, string $akar): bool
  {
    preg_match_all('~RewriteCond\s+(\S+)/framework/threatwatch/blokir/%\{REMOTE_ADDR\}~', $blok, $m);

    return collect($m[1])->contains(fn (string $alamat) => self::sama(str_replace('%{DOCUMENT_ROOT}', rtrim($akar, '/'), $alamat), storage_path()));
  }

  /** Aturan di atas blok Threatwatch (mis. cache halaman) dijalankan lebih dulu, sehingga bloknya terlewati. */
  private static function adaAturan(string $isi): bool
  {
    return preg_match('~^\s*RewriteRule\b~mi', $isi) === 1;
  }

  private static function sama(string $a, string $b): bool
  {
    return realpath($a) !== false && realpath($a) === realpath($b);
  }

  private function sehat(): bool
  {
    foreach ([1, 2] as $kali) {
      if (($status = $this->coba()?->status()) !== null && $status < 500) {
        return true;
      }
    }

    return false;
  }

  /** Buka lagi situsnya setelah tanya() berhasil, dengan rahasia baru. */
  private function coba(?string $alamat = null): ?Jawaban
  {
    $berkas = $this->tandai();
    try {
      return $this->buka((array) $this->jalan, $alamat);
    } finally {
      File::delete($berkas);
    }
  }

  /** Tulis rahasia baru. Satu berkas per pertanyaan, karena pemeriksaan dan pembaruan bisa bertanya di saat yang sama. */
  private function tandai(): string
  {
    Threatwatch::siapkan();
    foreach (File::glob(Threatwatch::folder('letak-*')) as $sisa) { // dari proses yang mati di tengah jalan
      time() - (int) @filemtime($sisa) > self::UMUR && File::delete($sisa);
    }
    $this->kunci = Str::random(40);
    File::put($berkas = Threatwatch::folder('letak-' . hash('sha256', $this->kunci)), $this->kunci);

    return $berkas;
  }

  private function buka(array $jalan, ?string $alamat = null): ?Jawaban
  {
    try {
      // Sertifikatnya tidak diperiksa (sering buatan sendiri di komputer lokal); keaslian jawabannya dijamin tandanya.
      return Http::withoutVerifying()->connectTimeout(3)->timeout(10)->withOptions(['curl' => $jalan])
        ->withHeaders([self::TANYA => hash('sha256', (string) $this->kunci), 'User-Agent' => 'Threatwatch'])
        ->get(rtrim((string) config('app.url'), '/') . ($alamat ?? '/' . trim((string) config('threatwatch.alamat'), '/') . '/letak-' . Str::lower(Str::random(16))));
    } catch (Throwable) {
      return null;
    }
  }

  private function sah(?Jawaban $jawab): ?array
  {
    return $jawab?->status() === 200 && hash_equals(hash_hmac('sha256', $jawab->body(), (string) $this->kunci), $jawab->header(self::TANDA))
      ? $jawab->json() : null;
  }

  /**
   * Cara membuka situsnya sendiri: lewat alamat resminya, atau langsung ke server ini bila alamat itu tidak bisa dibuka dari
   * dalam (jaringan hosting, atau tertahan pemeriksaan bot di CDN). Port 80 untuk container yang port luarnya berbeda.
   */
  private function jalanMungkin(): array
  {
    if (PHP_SAPI === 'cli-server' && (int) getenv('PHP_CLI_SERVER_WORKERS') < 2) {
      return []; // php artisan serve hanya melayani satu permintaan: membuka dirinya sendiri membuatnya macet
    }

    $sendiri = collect(['127.0.0.1', gethostbyname((string) gethostname())])->filter(fn ($ip) => filter_var($ip, FILTER_VALIDATE_IP))->unique();

    return [
      [],
      ...$sendiri->map(fn ($ip) => [CURLOPT_CONNECT_TO => ["::$ip:"]])->values(),
      ...(str_starts_with((string) config('app.url'), 'http://') ? [[CURLOPT_CONNECT_TO => ['::127.0.0.1:80']]] : []),
    ];
  }
}
