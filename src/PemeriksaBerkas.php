<?php

namespace Threatwatch;

use Illuminate\Support\Str;

/**
 * Mencari berkas yang tidak semestinya: skrip di folder unggahan, webshell, sisipan judi online, dan kode yang berubah sejak
 * terakhir disetujui. Kelas ini hanya membaca. Setiap berkas dicatat dengan sidik jarinya, jadi yang tidak berubah tidak dibaca ulang.
 *
 * Catatan sebuah berkas: s = ukuran dan waktunya, h = sidik jari isinya ('' = berkasnya hilang), d = sidik jari yang disetujui
 * (null = perubahannya tidak diikuti), t = temuannya [jenis, cuplikan], a = sidik jari yang ditandai aman, k = yang sudah dikabarkan.
 */
final class PemeriksaBerkas
{
  /** Jenis temuan berbahaya => penjelasannya, dari yang paling gawat. Urutan ini juga urutan tampilnya. */
  public const LABEL = [
    'webshell' => 'Ciri webshell: bisa menjalankan perintah dari luar',
    'pengunggah' => 'Pintu belakang: siapa pun bisa menaruh berkas di server ini',
    'samaran' => 'Halaman palsu: Google melihat isi yang berbeda dari pengunjung',
    'gambar' => 'Kode PHP di dalam gambar',
    'htaccess' => 'Pengaturan server web yang disusupi',
    'unggahan' => 'Skrip di folder unggahan',
    'judi' => 'Sisipan judi online',
    'asing' => 'Skrip asing di folder website',
  ];

  /** Hampir pasti milik penyusup, jadi hanya bisa ditandai aman satu per satu. */
  public const GAWAT = ['webshell', 'pengunggah', 'samaran'];

  /**
   * Huruf dalam [ ] supaya berkas ini sendiri tidak dianggap webshell atau sisipan judi. Polanya sengaja sempit: kode paket
   * di vendor penuh dengan eval, base64, dan exec yang sah.
   */
  private const WEBSHELL = [
    '~\b(eval|assert)\s*\([^;]{0,80}?\b(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode|strrev|hex2bin)\s*\(~i',
    '~\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|call_user_func(_array)?|create_function)\s*\(\s*[@(\s]*(\w+\s*\(\s*){0,2}\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER\s*\[\s*[\'"]HTTP_)~i',
    '~\b(include|require)(_once)?[\s(@]+\$_(GET|POST|REQUEST|COOKIE)\b~i',
    '~\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(|`[^`\n]{0,80}\$_(GET|POST|REQUEST|COOKIE)\b~i',
    '~\$\w+\s*\[\s*\d+\s*\]\s*\(\s*\$\w+\s*\[\s*\d+\s*\]\s*\)\s*\(~',
    '~\$\{\s*["\'](\\\\x[0-9a-f]{2}|\\\\[0-7]{2,3}){4,}~i',
    '~\bpreg_replace\s*\(\s*([\'"])(.)[^\'"]{0,60}\2[a-z]*e[a-z]*\1\s*,[^;]{0,120}\$_~i',
    '~[F]ilesMan|\b[b]374k|\b[W]SO_VERSION|\b[c]99sh|\b[r]57shell|[I]ndoXploit|\b[A]lfa ?Shell|[G]ecko ?Shell|[M]arijuana ?Shell|[P]HPSPY|[w]eevely|[p]0wny|[A]nonymous ?Fox|[0]byt3m1n1|\b[M]ini ?Shell\b|[t]inyfilemanager~i',
  ];

  /** Kode yang disembunyikan: eval di sebuah berkas yang juga memuat teks acak panjang. */
  private const TERSEMBUNYI = '~\beval\s*\(\s*[$\w]~i';

  private const ACAK = '~[\'"][A-Za-z0-9+/=]{2000}~';

  /** Menaruh kiriman pengunjung menjadi berkas. Tidak dicari di kode proyek ini sendiri: di sana wajar. */
  private const PENGUNGGAH = '~\b(move_uploaded_file|copy)\s*\(\s*\$_FILES\b|\bfile_put_contents\s*\([^;]{0,160}\$_(GET|POST|REQUEST|COOKIE|FILES)\b~i';

  /** Bot atau pengunjung dari Google diberi berkas lain, lalu berhenti. Hanya dicari di skrip yang membaca HTTP_USER_AGENT atau HTTP_REFERER. */
  private const SAMARAN = '~\b(stri?pos|str_contains|stristr|strstr|preg_match)\s*\([^;{}]{0,300}?\b(google|bing|bot|crawler|spider)[^;{}]{0,1500}?[){]\s*\{?\s*'
    . '((echo|print|die|exit)[\s(@]+(file_get_contents|curl_exec|base64_decode|gzinflate)\s*\(|readfile\s*\(|(include|require)(_once)?\b[^;{}]{1,160}(\.(txt|html?|log|dat|jpe?g|png|gif|ico|css)\b|;\s*(exit|die)\b))~i';

  private const HTACCESS = [
    '~^\s*(AddType|AddHandler)\s+\S*php\S*\s[^\n]*\.?\b(jpe?g|png|gif|ico|webp|svg|txt|html?|css|js|pdf|log)\b~mi',
    '~<Files(Match)?\b[^>\n]*(jpe?g|png|gif|ico|webp|svg|txt|pdf|log)[^>\n]*>(?:(?!</Files).){0,300}?\b(SetHandler|ForceType)\s+\S*php~si',
    '~^\s*RewriteCond\s+%\{HTTP_(REFERER|USER_AGENT)\}\s[^\n]*(google|bing|yahoo)(?:(?!RewriteRule).){0,600}RewriteRule\s+\S+\s+["\']?https?://~msi',
    '~\bauto_(prepend|append)_file\b~i',
  ];

  private const JUDI = '~slo[t] gacor|\bslo[t] ?(88|777)|situs slo[t]|\bmaxwi[n]|bandar toge[l]|toge[l] (online|hongkong|singapore|sgp|hk)|\brtp (live|slo[t])|scatter hita[m]|slo[t] (deposit|dana|thailand|online|demo|pulsa|qris|resmi|terpercaya)|(jud[i]|agen|link|daftar|bocoran|akun|bandar) slo[t]|mahjong way[s]|gates of olympu[s]|sweet bonanz[a]|poker onlin[e]|\bsbobe[t]|\bbandarq[q]|pragmatic pla[y]|situs jud[i]|jud[i] bola~i';

  private const PHP = 'php\d*|phtml|phar|pht';

  /** Yang bisa dijalankan server web, juga yang berakhiran ganda (foto.php.jpg). */
  private const SKRIP = '~\.(' . self::PHP . ')(\.[^.]+)?$|\.(cgi|pl|py|sh|aspx?|jsp)$~i';

  private const GAMBAR = '~\.(jpe?g|png|gif|webp|bmp|ico|svg|avif)$~i';

  /** Berkas yang diperiksa, menurut jenis foldernya. */
  private const DIPERIKSA = [
    'kode' => '~\.(' . self::PHP . '|inc)$|(^|/)(artisan|\.env|\.htaccess|\.user\.ini)$~i',
    'sementara' => '~\.php$~i',
    'web' => '~\.(' . self::PHP . ')(\.[^.]+)?$|\.(cgi|pl|py|sh|aspx?|jsp|inc|m?js|s?html?|jpe?g|png|gif|webp|bmp|ico|svg|avif)$|(^|/)(\.htaccess|\.user\.ini)$~i',
    'unggahan' => '~\.(' . self::PHP . ')(\.[^.]+)?$|\.(cgi|pl|py|sh|aspx?|jsp|s?html?|jpe?g|png|gif|webp|bmp|ico|svg|avif)$|(^|/)(\.htaccess|\.user\.ini)$~i',
  ];

  private const LEWATI = ['.', '..', 'node_modules', '.git', '.svn', '.hg', '.idea', '.vscode'];

  /** Yang lebih besar hanya dibaca awalnya (kode), atau awal dan akhirnya (gambar). */
  private const MAKS_KODE = 3 * 1024 * 1024;

  private const UJUNG = 65536;

  private string $dasar;

  private ?string $publik;

  /** @param  string  $web  folder yang dibuka pengunjung */
  public function __construct(private string $web)
  {
    $this->dasar = realpath(base_path()) ?: base_path();
    $this->publik = self::nyata(public_path());
    $this->web = self::nyata($web) ?? $this->publik ?? $web;
  }

  /** Tanda versi polanya: bila berubah, semua berkas dibaca ulang. */
  public static function versi(): string
  {
    return substr((string) sha1_file(__FILE__), 0, 12);
  }

  /** Dua frasa judi yang berbeda sudah cukup di dalam kode; satu saja bisa berasal dari judul berita. @return list<string> */
  public static function judi(string $isi): array
  {
    preg_match_all(self::JUDI, $isi, $m);

    return array_values(array_unique(array_map('strtolower', $m[0])));
  }

  /** Folder yang harus ditelusuri: [jenis, alamat]. @return list<array{string, string}> */
  public function akar(): array
  {
    $unggahan = array_filter(array_map(realpath(...), [storage_path('app/public'), ...array_values((array) config('filesystems.links'))]));

    return array_values(array_filter([
      ['kode', $this->dasar],
      ['sementara', self::nyata(app()->bootstrapPath('cache'))],
      ['sementara', self::nyata((string) config('view.compiled'))],
      // Bila seluruh proyek ditaruh di folder domain, isinya tetap diperiksa sebagai kode.
      ...array_map(fn ($f) => ['web', $f], array_diff(array_unique(array_filter([$this->publik, $this->web])), [$this->dasar])),
      ...array_map(fn ($f) => ['unggahan', $f], array_unique($unggahan)),
    ], fn ($a) => $a[1] !== null));
  }

  /**
   * Telusuri folder di $tumpukan sampai habis atau waktunya habis; berkasnya ditambahkan ke $daftar sebagai "jenis:alamat".
   *
   * @return bool semuanya sudah ditelusuri
   */
  public function telusuri(array &$tumpukan, array &$daftar, float $batas): bool
  {
    $akar = array_column($this->akar(), 1);
    $simpanan = self::nyata(storage_path());
    $lewati = (array) config('threatwatch.pemeriksaan.lewati');
    for ($i = 0; $tumpukan && ($i === 0 || microtime(true) < $batas); $i++) { // paling sedikit satu folder, supaya selalu maju
      [$jenis, $folder] = array_pop($tumpukan);
      $utama = in_array($folder, $akar, true);
      if (! $utama && $jenis === 'web') {
        if ($lain = self::aplikasiLain($folder)) {
          $daftar[] = "lain:$folder:$lain";
          continue;
        }
        if ($situs = self::situsLain($folder)) {
          $daftar[] = "situs:$folder:$situs";
          $jenis = 'tetangga';
        }
      }
      if (! $isi = @scandir($folder)) {
        $daftar[] = "lain:$folder:tidak bisa dibaca";
        continue;
      }

      foreach (array_diff($isi, self::LEWATI) as $nama) {
        $alamat = "$folder/$nama";
        if (is_link($alamat) || ($lewati && Str::is($lewati, $this->tulis($alamat)))) {
          continue;
        }
        if (is_dir($alamat)) {
          // Folder yang punya jenisnya sendiri ditelusuri dari akar(); storage selain itu bukan kode dan tidak dibuka pengunjung.
          if (! in_array($alamat, $akar, true) && $alamat !== $simpanan) {
            $tumpukan[] = [$jenis, $alamat];
          }
        } elseif (preg_match(self::DIPERIKSA[$jenis === 'tetangga' ? 'web' : $jenis], $alamat)) {
          $daftar[] = "$jenis:$alamat";
        }
      }
    }

    return $tumpukan === [];
  }

  /**
   * Periksa satu berkas dari daftar. Isinya hanya dibaca bila ukuran atau waktunya berubah, atau $ulang.
   *
   * @param  array|null  $lama  catatan sebelumnya
   * @param  bool  $sah  anggap yang ada sekarang sudah disetujui (pemeriksaan pertama, atau komputer lokal)
   * @return array{string, array}|null [alamat, catatan]; null = berkasnya baru saja hilang
   */
  public function periksa(string $baris, ?array $lama, bool $ulang, bool $sah): ?array
  {
    [$jenis, $alamat] = explode(':', $baris, 2);
    if ($jenis === 'lain' || $jenis === 'situs') {
      $titik = strrpos($alamat, ':');
      $catatan = ['s' => '', 'h' => substr($alamat, $titik + 1), 't' => null, 'l' => $jenis === 'lain' ? 1 : 2];
      $alamat = substr($alamat, 0, $titik);
    } else {
      clearstatcache(true, $alamat);
      if (! $stat = @lstat($alamat)) {
        return null;
      }
      $keadaan = "$stat[size]-$stat[mtime]-$stat[ctime]";
      $catatan = ! $ulang && $lama && $lama['s'] === $keadaan && $lama['h'] !== ''
        ? ['s' => $keadaan, 'h' => $lama['h'], 't' => $lama['t'] ?? null]
        // Waktunya dicatat per detik. Yang baru saja disentuh bisa berubah lagi di detik yang sama, jadi berikutnya tetap dibaca.
        : ['s' => max($stat['mtime'], $stat['ctime']) >= time() - 1 ? "$keadaan~" : $keadaan] + $this->baca($jenis, $alamat, $stat);
    }

    // Situs lain yang baru muncul tidak perlu diikuti foldernya: semua skrip di dalamnya sudah tercatat baru.
    $diikuti = ! in_array($jenis, ['unggahan', 'sementara', 'situs'], true) && ! preg_match(self::GAMBAR, $alamat);
    $catatan['d'] = match (true) {
      ! $diikuti => null,
      $sah => $catatan['h'],
      default => $lama['d'] ?? '',
    };

    return [$alamat, $catatan + array_filter(['a' => $lama['a'] ?? null, 'k' => $lama['k'] ?? null])];
  }

  /**
   * Boleh dihapus dari dasbor? Hanya yang bukan bagian dari aplikasinya, karena menghapus kode yang dipakai membuat situsnya
   * galat: berkas yang belum ada saat terakhir disetujui, isi folder unggahan dan sementara, serta skrip dan gambar di folder website.
   */
  public function bisaDihapus(string $alamat, array $catatan): bool
  {
    if (($catatan['d'] ?? null) === '') {
      return true;
    }
    $atur = preg_match('~/\.(htaccess|user\.ini)$~', $alamat) === 1;
    if ($this->pintu($alamat) || ($atur && in_array(dirname($alamat), [$this->dasar, $this->publik, $this->web], true))
      || (($atur || basename($alamat) === 'index.php') && self::situsLain(dirname($alamat)))) {
      return false;
    }

    return match ($this->jenis($alamat)) {
      'unggahan', 'sementara' => true,
      'web' => $atur || preg_match(self::SKRIP, $alamat) || preg_match(self::GAMBAR, $alamat),
      default => false,
    };
  }

  /** Jenis folder tempat berkas itu berada; yang paling dalam yang berlaku. */
  private function jenis(string $alamat): ?string
  {
    return collect($this->akar())->filter(fn ($a) => str_starts_with($alamat, "$a[1]/"))->sortByDesc(fn ($a) => strlen($a[1]))->first()[0] ?? null;
  }

  /** Alamat untuk ditampilkan: dari akar proyek, atau dari folder website. */
  public function tulis(string $alamat): string
  {
    return match (true) {
      str_starts_with($alamat, "$this->dasar/") => substr($alamat, strlen($this->dasar) + 1),
      str_starts_with($alamat, "$this->web/") => basename($this->web) . substr($alamat, strlen($this->web)),
      default => $alamat,
    };
  }

  /** @return array{h: string, t: array{string, string}|null} */
  private function baca(string $jenis, string $alamat, array $stat): array
  {
    if (preg_match(self::GAMBAR, $alamat) && ! preg_match(self::SKRIP, $alamat)) {
      return ['h' => substr(hash('sha256', "$stat[size]-$stat[mtime]"), 0, 32), 't' => $this->gambar($alamat, $stat['size'])];
    }

    $isi = (string) @file_get_contents($alamat, length: self::MAKS_KODE);

    return [
      'h' => substr($stat['size'] > self::MAKS_KODE ? (string) @hash_file('sha256', $alamat) : hash('sha256', $isi), 0, 32),
      't' => basename($alamat) === '.env' ? null : $this->nilai($jenis, $alamat, $isi),
    ];
  }

  /** @return array{string, string}|null */
  private function nilai(string $jenis, string $alamat, string $isi): ?array
  {
    if (preg_match('~/\.(htaccess|user\.ini)$~', $alamat)) {
      foreach (self::HTACCESS as $pola) {
        if (preg_match($pola, $isi, $m, PREG_OFFSET_CAPTURE)) {
          return ['htaccess', self::cuplikan($isi, $m[0][1])];
        }
      }

      return null;
    }

    $skrip = preg_match(self::SKRIP, $alamat) === 1;
    if ($skrip || $jenis === 'kode' || str_ends_with($alamat, '.inc')) {
      foreach (self::WEBSHELL as $pola) {
        if (preg_match($pola, $isi, $m, PREG_OFFSET_CAPTURE)) {
          return ['webshell', self::cuplikan($isi, $m[0][1])];
        }
      }
      if (preg_match(self::ACAK, $isi) && preg_match(self::TERSEMBUNYI, $isi, $m, PREG_OFFSET_CAPTURE)) {
        return ['webshell', self::cuplikan($isi, $m[0][1])];
      }
      if (preg_match('~HTTP_(USER_AGENT|REFERER)~', $isi) && preg_match(self::SAMARAN, $isi, $m, PREG_OFFSET_CAPTURE)) {
        return ['samaran', self::cuplikan($isi, $m[0][1])];
      }
    }

    if ($skrip && $jenis !== 'kode' && $jenis !== 'sementara' && ! self::kosong($isi) && ! $this->pintu($alamat)) {
      if (preg_match(self::PENGUNGGAH, $isi, $m, PREG_OFFSET_CAPTURE)) {
        return ['pengunggah', self::cuplikan($isi, $m[0][1])];
      }
      if ($jenis !== 'tetangga') {
        return [$jenis === 'unggahan' ? 'unggahan' : 'asing', self::cuplikan($isi, 0)];
      }
    }

    $judi = $jenis === 'sementara' ? [] : self::judi($isi);

    return count($judi) > 1 ? ['judi', mb_strimwidth(implode(', ', $judi), 0, 200, '…')] : null;
  }

  /** @return array{string, string}|null */
  private function gambar(string $alamat, int $ukuran): ?array
  {
    $isi = (string) @file_get_contents($alamat, length: self::UJUNG);
    if ($ukuran > self::UJUNG) {
      $isi .= @file_get_contents($alamat, offset: max(self::UJUNG, $ukuran - self::UJUNG));
    }

    return ($di = stripos($isi, '<?php')) === false ? null : ['gambar', self::cuplikan($isi, $di)];
  }

  /** index.php milik situs ini sendiri. */
  private function pintu(string $alamat): bool
  {
    return in_array($alamat, ["$this->publik/index.php", "$this->web/index.php"], true);
  }

  /** Berkas penjaga folder, mis. index.php yang hanya berisi komentar. */
  private static function kosong(string $isi): bool
  {
    return trim((string) preg_replace('~<\?php|\?>|/\*.*?\*/|(//|#)[^\n]*~s', '', substr($isi, 0, 2000))) === '' && strlen($isi) < 2000;
  }

  /** Aplikasi lain di dalam folder website tidak diperiksa: isinya bukan urusan proyek ini. */
  private static function aplikasiLain(string $folder): ?string
  {
    return match (true) {
      is_file("$folder/wp-includes/version.php") => 'WordPress',
      is_file("$folder/artisan") && is_file("$folder/bootstrap/app.php") => 'aplikasi Laravel lain',
      default => null,
    };
  }

  /**
   * Situs lain yang kodenya dikenali, mis. folder subdomain di public_html. Skripnya memang semestinya ada, jadi yang dicari
   * hanya ciri jahat dan perubahannya. Folder tanpa aplikasi yang dikenali tetap dianggap asing.
   */
  private static function situsLain(string $folder): ?string
  {
    return match (true) {
      is_file("$folder/system/core/CodeIgniter.php") && is_dir("$folder/application") => 'CodeIgniter',
      is_file("$folder/index.php") && preg_match('~LARAVEL_START.*bootstrap/app\.php~s', (string) @file_get_contents("$folder/index.php", length: 4096)) === 1 => 'Laravel',
      default => null,
    };
  }

  private static function cuplikan(string $isi, int $di): string
  {
    $potong = substr($isi, max(0, $di - 40), 240);

    return mb_strimwidth(trim((string) preg_replace('~[^\PC]+|\s+~u', ' ', mb_scrub($potong))), 0, 200, '…');
  }

  private static function nyata(string $alamat): ?string
  {
    return $alamat === '' ? null : (realpath($alamat) ?: null);
  }
}
