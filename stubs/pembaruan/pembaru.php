<?php

/*
 * Pekerja pembaruan paket. Berjalan di proses tersendiri dan isinya PHP murni, karena vendor-nya sendiri yang ditukar.
 * Disalin ke storage/framework/threatwatch/pembaruan, lalu dijalankan Threatwatch\Pembaru.
 *
 *   php pembaru.php <id>              mengerjakan kerja.json: rencana | pasang | kembalikan
 *   php pembaru.php --kembalikan      mengembalikan paket yang lama walaupun Laravel tidak bisa jalan
 *
 * Yang sedang dipakai situs tidak disentuh sampai paket barunya lulus semua pemeriksaan di folder "baru".
 */

namespace Threatwatch\Pembaruan;

if (PHP_SAPI !== 'cli') {
  exit;
}
require_once __DIR__ . '/penyelamat.php';

/** Berhenti dengan sebab yang bisa dibaca pemakai dasbor. */
final class Berhenti extends \RuntimeException
{
  public function __construct(string $pesan, public string $rinci = '')
  {
    parent::__construct($pesan);
  }
}

final class Pekerja
{
  /** Composer yang diunduh bila server tidak punya. Sidik jarinya dari getcomposer.org/download. */
  private const COMPOSER = '2.11.4';

  private const SIDIK_COMPOSER = '564e8ef1c09f08d3e3244b652e61379ee5153a8ea014debce0490ac9f81ec8de';

  private const UNDUHAN = [
    'https://getcomposer.org/download/' . self::COMPOSER . '/composer.phar',
    'https://github.com/composer/composer/releases/download/' . self::COMPOSER . '/composer.phar',
  ];

  /** Pilihan "seperlunya saja" (-m) baru ada sejak versi ini. */
  private const COMPOSER_TERENDAH = '2.7.0';

  private const SENDIRI = 'icangg05/laravel-threatwatch';

  /** Situsnya dibuka paling banyak sekian kali sebelum dianggap tidak bisa dibuka dari sini. */
  private const COBA = 3;

  /** Sekali membuka situsnya, jawaban 403 diulang sampai sekian kali. */
  private const ULANG_403 = 6;

  /** Folder sementara Composer; ikut terhapus bersama folder rumah-nya. */
  private const SEMENTARA = 'rumah/sementara';

  /** Isi proyek yang tidak ikut ditautkan ke folder "baru". */
  private const TIDAK_DITAUTKAN = ['.', '..', 'vendor', 'storage', 'node_modules', '.git', 'composer.json', 'composer.lock', 'auth.json'];

  private string $baru;

  private string $catatan;

  /** Kenapa luar() terakhir gagal: [kalimatnya, pesan asli cURL]. */
  private array $sebab = ['', ''];

  /** @param  array  $k  isi kerja.json */
  public function __construct(private string $folder, private array $k)
  {
    $this->baru = "$folder/baru";
    $this->catatan = "$folder/catatan.txt";
  }

  public function jalankan(): void
  {
    @file_put_contents($this->catatan, '');
    @chmod($this->catatan, 0600);
    try {
      match ($this->k['kerja']) {
        'rencana' => $this->rencana(),
        'pasang' => $this->pasang(),
        'kembalikan' => $this->kembalikan(),
      };
    } catch (Berhenti $e) {
      $this->selesai('gagal', $e->getMessage() . ' Situsnya tidak berubah.', $e->rinci);
    } catch (\Throwable $e) {
      $this->selesai('gagal', $e->getMessage() . ' (' . basename($e->getFile()) . ':' . $e->getLine() . '). Situsnya tidak berubah.');
    }
  }

  // --- rencana: menentukan versi, tanpa mengubah apa pun di situsnya

  private function rencana(): void
  {
    $this->kabari(4, 'Memeriksa syarat');
    $this->syarat();
    hapusFolder($this->baru);
    mkdir($this->baru, 0700);

    $dasar = $this->k['tempat'];
    $lama = json_decode((string) file_get_contents($dasar['lock']));
    $json = json_decode((string) file_get_contents($dasar['json']));
    if (! is_object($lama) || ! is_object($json) || ! isset($lama->packages)) {
      throw new Berhenti('composer.json atau composer.lock tidak bisa dibaca.');
    }
    $this->seiring($lama);

    $this->kabari(12, 'Mencari Composer');
    $composer = $this->composer();

    $this->kabari(40, 'Menentukan versi', ['composer' => $composer['tulisan']]);
    $minta = array_column($this->k['paket'], 'nama');
    $dikunci = $this->paketSendiri($json, $lama);
    if ($this->k['jenis'] === 'threatwatch' && isset($dikunci[self::SENDIRI])) {
      $dikunci[self::SENDIRI] = $this->rilisBaru($dikunci[self::SENDIRI]);
    }

    $this->tulisJson("$this->baru/composer.json", $this->composerJson($json, array_values($dikunci)));
    is_file("$dasar[vendor]/../auth.json") && copy("$dasar[vendor]/../auth.json", "$this->baru/auth.json");
    $perintah = [...$composer['perintah'], 'update', ...$minta, '--minimal-changes', '--no-install', '--no-scripts', '--no-plugins', '--no-audit', '--no-progress', '--no-interaction', '--no-ansi'];
    $luas = [...$perintah, '--with-all-dependencies'];
    // Urutan percobaannya. Paket lain yang celahnya belum ada perbaikannya bisa menahan semuanya, jadi terakhir dicoba tanpa penahan itu.
    $cara = [...($this->k['jenis'] === 'threatwatch' ? [[$perintah, []]] : []), [$luas, []], [$luas, ['COMPOSER_NO_SECURITY_BLOCKING' => '1']]];
    foreach ($cara as [$perintah, $lingkungan]) {
      copy($dasar['lock'], "$this->baru/composer.lock");
      $hasil = $this->composerJalan($perintah, $lingkungan);
      if ($hasil['kode'] === 0) {
        break;
      }
    }
    if ($hasil['kode'] !== 0) {
      throw new Berhenti(self::sebabComposer($hasil['isi']), self::akhir($hasil['isi']));
    }

    $kini = json_decode((string) file_get_contents("$this->baru/composer.lock"));
    [$ubah, $manual] = $this->bandingkan($lama, $kini);
    $this->siapkanLock($lama, $kini, $this->k['jenis'] === 'threatwatch' ? array_diff_key($dikunci, [self::SENDIRI => 1]) : $dikunci);

    $rencana = [
      'id' => $this->k['id'], 'jenis' => $this->k['jenis'], 'ubah' => $ubah, 'manual' => $manual, 'composer' => $composer, 'waktu' => time(),
      'darurat' => bin2hex(random_bytes(20)), 'sidik' => sidik($dasar['vendor']), 'lock' => sha1_file($dasar['lock']), 'json' => sha1_file($dasar['json']),
    ];
    tulis("$this->folder/rencana.json", $rencana);
    $this->selesai('siap', null, '', compact('ubah', 'manual') + ['darurat' => $rencana['darurat']]);
  }

  /**
   * vendor yang diunggah tanpa composer.lock-nya ditolak: composer akan menyamakannya dengan composer.lock yang lama, jadi ada
   * paket yang turun versi tanpa tertulis di daftar perubahannya.
   */
  private function seiring(object $lock): void
  {
    $isi = json_decode((string) @file_get_contents("{$this->k['tempat']['vendor']}/composer/installed.json"), true);
    if (! isset($isi['packages'])) {
      throw new Berhenti('Daftar paket di vendor/composer/installed.json tidak bisa dibaca. Unggah lagi folder vendor-nya.');
    }
    $ada = self::terpasang($isi);
    $wajib = self::terpasang(json_decode(json_encode(['packages' => $lock->packages]), true));
    $boleh = $wajib + self::terpasang(json_decode(json_encode(['packages' => $lock->{'packages-dev'} ?? []]), true));

    $beda = [];
    foreach ($ada + (($isi['dev'] ?? true) ? $boleh : $wajib) as $nama => $_) {
      if (($ada[$nama] ?? null) !== ($boleh[$nama] ?? null)) {
        [$satu, $dua] = array_map(fn ($p) => $p === null ? 'tidak ada' : explode(' ', $p)[0], [$ada[$nama] ?? null, $boleh[$nama] ?? null]);
        $beda[] = "$nama terpasang $satu, di composer.lock $dua" . ($satu === $dua ? ' dari commit lain' : '');
      }
    }
    if ($beda) {
      throw new Berhenti("Folder vendor dan composer.lock tidak seiring: $beda[0]. Unggah composer.json dan composer.lock dari proyek yang sama dengan vendor-nya, lalu coba lagi.", count($beda) > 1 ? implode("\n", array_slice($beda, 0, 30)) : '');
    }
  }

  /** @return array<string, string> nama => "versi commit", dari isi installed.json atau composer.lock */
  private static function terpasang(array $isi): array
  {
    return array_column(array_map(fn ($p) => [strtolower($p['name']), $p['version'] . ' ' . ($p['dist']['reference'] ?? $p['source']['reference'] ?? '')], $isi['packages'] ?? []), 1, 0);
  }

  private function syarat(): void
  {
    $t = $this->k['tempat'];
    foreach (['curl', 'json', 'phar', 'openssl', 'mbstring'] as $ekstensi) {
      extension_loaded($ekstensi) || throw new Berhenti("PHP di terminal server ini tidak punya ekstensi $ekstensi.");
    }
    if (! extension_loaded('zip') && $this->jalan(['unzip', '-v'], 10)['kode'] !== 0) {
      throw new Berhenti('PHP di terminal server ini tidak punya ekstensi zip.');
    }
    foreach ([dirname($t['vendor']), $t['vendor'], $t['lock'], $this->folder, dirname($t['cache']['packages'])] as $tempat) {
      is_writable($tempat) || throw new Berhenti("$tempat tidak bisa ditulis oleh pengguna yang menjalankan situs ini.");
    }
    if (is_link($t['vendor']) || stat($t['vendor'])['dev'] !== stat($this->folder)['dev']) {
      throw new Berhenti('Folder vendor dan storage harus berada di disk yang sama, dan vendor bukan tautan.');
    }
    if (function_exists('posix_geteuid') && fileowner($t['vendor']) !== posix_geteuid()) {
      throw new Berhenti('Folder vendor milik pengguna lain. Jalankan sebagai pemiliknya.');
    }
    $perlu = 2 * self::ukuran($t['vendor']) + 60 * 1024 * 1024;
    $sisa = @disk_free_space($this->folder);
    if ($sisa !== false && $sisa < $perlu) {
      throw new Berhenti('Sisa ruang disk kurang: perlu ' . ceil($perlu / 1048576) . ' MB, tersisa ' . floor($sisa / 1048576) . ' MB.');
    }
  }

  /**
   * Composer milik server bila ada dan cukup baru; bila tidak, satu berkas resminya diunduh dan disimpan untuk berikutnya.
   *
   * @return array{perintah: list<string>, tulisan: string}
   */
  private function composer(): array
  {
    $php = [$this->k['php'], '-d', 'allow_url_fopen=1', '-d', 'memory_limit=-1', '-d', "sys_temp_dir=$this->folder/" . self::SEMENTARA];
    $tempat = array_filter([...explode(PATH_SEPARATOR, (string) getenv('PATH')), '/usr/local/bin', '/usr/bin', '/opt/cpanel/composer/bin']);
    $kandidat = array_unique([...array_map(fn ($f) => rtrim($f, '/') . '/composer', $tempat), dirname($this->k['tempat']['vendor']) . '/composer.phar']);
    foreach ($kandidat as $berkas) {
      if (! @is_file($berkas)) {
        continue;
      }
      $hasil = $this->composerJalan([...$php, $berkas, '--version', '--no-ansi'], batas: 30);
      if ($hasil['kode'] === 0 && preg_match('~^Composer (?:version )?(\d+\.\d+\.\d+)~m', $hasil['isi'], $m) && version_compare($m[1], self::COMPOSER_TERENDAH, '>=')) {
        return ['perintah' => [...$php, $berkas], 'tulisan' => "Composer $m[1] milik server"];
      }
    }

    $sah = fn (string $berkas) => is_file($berkas) && hash_equals(self::SIDIK_COMPOSER, (string) hash_file('sha256', $berkas));
    $phar = "$this->folder/composer.phar";
    if (! $sah($phar)) {
      $this->kabari(18, 'Mengunduh Composer');
      foreach (self::UNDUHAN as $alamat) {
        if ($this->unduh($alamat, "$phar.sebagian") && $sah("$phar.sebagian") && rename("$phar.sebagian", $phar)) {
          break;
        }
      }
      @unlink("$phar.sebagian");
      $sah($phar) || throw new Berhenti('Composer tidak bisa diunduh dari getcomposer.org maupun github.com, atau isinya tidak cocok dengan sidik jarinya.');
    }

    return ['perintah' => [...$php, $phar], 'tulisan' => 'Composer ' . self::COMPOSER . ', diunduh'];
  }

  /** Paket yang diambil dari repo sendiri, bukan Packagist. Dikunci ke versi terpasang, supaya tidak memakai jatah API GitHub. @return array<string, object> */
  private function paketSendiri(object $json, object $lock): array
  {
    $baku = fn (string $alamat) => strtolower(preg_replace(['~^git@([^:]+):~', '~\.git/?$|/$~'], ['https://$1/', ''], $alamat));
    $repo = [];
    foreach ((array) ($json->repositories ?? []) as $r) {
      if (is_object($r) && in_array($r->type ?? '', ['vcs', 'git', 'github', 'gitlab', 'bitbucket'], true)) {
        $repo[] = $baku((string) $r->url);
      }
    }

    $paket = [];
    foreach ([...$lock->packages, ...($lock->{'packages-dev'} ?? [])] as $p) {
      if (isset($p->source->url) && in_array($baku($p->source->url), $repo, true)) {
        $paket[$p->name] = $p;
      }
    }

    return $paket;
  }

  /** composer.json untuk folder "baru": isinya sama, tetapi tanpa skrip, dan repo sendiri diganti paket yang sudah dikunci. */
  private function composerJson(object $json, array $dikunci): object
  {
    $json = clone $json;
    $lain = array_filter((array) ($json->repositories ?? []), fn ($r) => ! is_object($r) || ! in_array($r->type ?? '', ['vcs', 'git', 'github', 'gitlab', 'bitbucket'], true));
    $repo = array_map(fn ($p) => ['type' => 'package', 'package' => $p], $dikunci);
    foreach ($lain as $nama => $r) {
      $repo[] = is_int($nama) || is_object($r) ? $r : [$nama => $r]; // {"packagist.org": false}
    }
    unset($json->repositories, $json->scripts, $json->{'scripts-descriptions'}, $json->{'scripts-aliases'});
    $repo && $json->repositories = $repo;
    $json->config = clone (object) ($json->config ?? []);
    $json->config->{'preferred-install'} = 'dist';
    unset($json->config->{'vendor-dir'}, $json->config->{'bin-dir'});

    return $json;
  }

  /** Keterangan paket Threatwatch untuk rilis yang dituju; isinya dari composer.json rilis itu sendiri. */
  private function rilisBaru(object $lama): object
  {
    ['versi' => $versi, 'commit' => $commit] = $this->k['rilis'];
    $zip = "$this->folder/rilis.zip";
    $alamat = 'https://api.github.com/repos/' . self::SENDIRI . "/zipball/$commit";
    if (! $this->unduh(self::unduhan($alamat), $zip) || ! $isi = $this->dariZip($zip, 'composer.json')) {
      throw new Berhenti("Threatwatch $versi tidak bisa diunduh dari github.com.");
    }
    @unlink($zip);
    $baru = clone $lama;
    foreach (['require', 'require-dev', 'autoload', 'autoload-dev', 'extra', 'description', 'license', 'type', 'suggest', 'conflict'] as $kunci) {
      unset($baru->$kunci);
      isset($isi->$kunci) && $baru->$kunci = $isi->$kunci;
    }
    is_string($baru->license ?? null) && $baru->license = [$baru->license];
    unset($baru->time, $baru->support);
    $baru->version = "v$versi";
    $baru->source = (object) ['type' => 'git', 'url' => $lama->source->url, 'reference' => $commit];
    $baru->dist = (object) ['type' => 'zip', 'url' => $alamat, 'reference' => $commit, 'shasum' => ''];

    return $baru;
  }

  private function dariZip(string $zip, string $nama): ?object
  {
    if (! class_exists(\ZipArchive::class)) {
      $hasil = $this->jalan(['unzip', '-p', $zip, "*/$nama"], 30);

      return $hasil['kode'] === 0 ? json_decode($hasil['isi']) : null;
    }
    $z = new \ZipArchive;
    if ($z->open($zip) !== true) {
      return null;
    }
    $isi = json_decode((string) $z->getFromName(explode('/', (string) $z->getNameIndex(0))[0] . "/$nama"));
    $z->close();

    return is_object($isi) ? $isi : null;
  }

  /**
   * Yang berubah menurut composer.lock yang baru. Ditolak bila ada yang turun, dibuang, atau melompat ke versi besar.
   *
   * @return array{list<array{nama: string, dari: ?string, ke: string}>, list<array{nama: string, versi: string, aman: ?string}>}
   */
  private function bandingkan(object $lama, object $kini): array
  {
    $versi = fn (object $lock) => array_column(array_map(fn ($p) => [$p->name, $p], [...$lock->packages, ...($lock->{'packages-dev'} ?? [])]), 1, 0);
    [$dulu, $nanti] = [$versi($lama), $versi($kini)];
    $angka = fn (object $p) => ltrim($p->version, 'v');

    $ubah = [];
    foreach ($dulu as $nama => $p) {
      $n = $nanti[$nama] ?? throw new Berhenti("Pembaruan ini membuang paket $nama. Perbarui lewat komputer Anda, supaya bisa diuji dulu.");
      if ($n->version === $p->version) {
        if (($n->dist->reference ?? '') !== ($p->dist->reference ?? '')) {
          throw new Berhenti("Isi $nama {$p->version} di sumbernya tidak sama lagi dengan yang terpasang. Periksa paket itu sebelum memperbarui.");
        }
        continue;
      }
      if (! ctype_digit($angka($p)[0] ?? '') || ! ctype_digit($angka($n)[0] ?? '') || version_compare($angka($n), $angka($p), '<')) {
        throw new Berhenti("$nama akan berpindah dari {$p->version} ke {$n->version}. Itu bukan pembaruan, jadi dibatalkan.");
      }
      if ((int) $angka($n) !== (int) $angka($p)) {
        throw new Berhenti("$nama akan melompat dari {$p->version} ke {$n->version}. Versi besar bisa mengubah cara kerjanya, jadi perbarui lewat komputer Anda.");
      }
      $ubah[] = ['nama' => $nama, 'dari' => $angka($p), 'ke' => $angka($n)];
    }
    foreach (array_diff_key($nanti, $dulu) as $nama => $n) {
      $ubah[] = ['nama' => $nama, 'dari' => null, 'ke' => $angka($n)];
    }

    $manual = [];
    foreach ($this->k['paket'] as $p) {
      $jadi = isset($nanti[$p['nama']]) ? $angka($nanti[$p['nama']]) : '0';
      $sesudah = preg_replace('~^di atas ~', '', (string) $p['aman'], count: $diAtas);
      if ($p['aman'] === null || version_compare(self::baku($jadi), self::baku($sesudah), $diAtas ? '<=' : '<')) {
        $manual[] = ['nama' => $p['nama'], 'versi' => $jadi, 'aman' => $p['aman']];
      }
    }
    if (! $ubah) {
      throw new Berhenti('Tidak ada versi baru yang diizinkan composer.json. Ubah batas versinya di komputer Anda, lalu perbarui dari sana.');
    }

    return [$ubah, $manual];
  }

  /** Empat angka, supaya 2.0 sama dengan 2.0.0. */
  private static function baku(string $versi): string
  {
    preg_match('~^([\d.]*)(.*)$~', $versi, $m);

    return implode('.', array_pad(explode('.', $m[1]), 4, '0')) . $m[2];
  }

  /** composer.lock untuk memasang (diunduh tanpa jatah API), dan yang akan dipakai proyeknya (ditulis seperti aslinya). */
  private function siapkanLock(object $lama, object $kini, array $dikunci): void
  {
    $jadi = unserialize(serialize($kini));
    $jadi->{'content-hash'} = $lama->{'content-hash'}; // composer.json proyeknya tidak berubah
    foreach (['packages', 'packages-dev'] as $kelompok) {
      foreach ($jadi->$kelompok ?? [] as $i => $p) {
        isset($dikunci[$p->name]) && $jadi->$kelompok[$i] = $dikunci[$p->name];
      }
      foreach ($kini->$kelompok ?? [] as $p) {
        isset($p->dist->url) && $p->dist->url = self::unduhan($p->dist->url);
      }
    }
    $this->tulisJson("$this->baru/composer.lock.jadi", $jadi);
    $this->tulisJson("$this->baru/composer.lock", $kini);
  }

  /** Alamat zip langsung: isinya sama, tetapi tidak dibatasi 60 unduhan per jam. */
  private static function unduhan(string $alamat): string
  {
    return preg_replace('~^https://api\.github\.com/repos/([\w.-]+/[\w.-]+)/zipball/([0-9a-f]{40})$~', 'https://codeload.github.com/$1/legacy.zip/$2', $alamat);
  }

  // --- pasang

  private function pasang(): void
  {
    $t = $this->k['tempat'];
    $r = baca("$this->folder/rencana.json");
    if (! $r || $r['id'] !== $this->k['rencana'] || ! is_file("$this->baru/composer.lock.jadi") || $r['sidik'] !== sidik($t['vendor']) || $r['lock'] !== sha1_file($t['lock']) || $r['json'] !== sha1_file($t['json'])) {
      throw new Berhenti('Paket atau composer.lock sudah berubah sejak daftarnya dibuat. Ulangi dari awal.');
    }
    $this->catat(array_intersect_key($r, ['ubah' => 1, 'manual' => 1, 'darurat' => 1]) + ['composer' => $r['composer']['tulisan']]);

    try {
      $this->kabari(4, 'Menyalin paket yang terpasang');
      $this->syarat();
      $this->tautkan();
      salin($t['vendor'], "$this->baru/vendor");

      $this->kabari(18, 'Mengunduh dan memasang di salinan');
      $this->pasangSalinan($r);

      $this->kabari(48, 'Memeriksa isi paket baru');
      $hasil = $this->artisan(['threatwatch:update', '--langkah=periksa'], 120);
      if ($hasil['kode'] !== 0) {
        throw new Berhenti('Pemeriksaan paket baru tidak lolos, jadi tidak dipasang.', self::akhir($hasil['isi']));
      }

      $this->kabari(56, 'Mencoba aplikasinya dengan paket baru');
      $halaman = $this->coba();
      for ($kali = 1; ($sebelum = $this->luar($halaman)) === null; $kali++) {
        if ($kali === self::COBA) {
          throw new Berhenti('Situs ini tidak bisa dibuka dari servernya sendiri setelah ' . self::COBA . " kali dicoba ({$this->sebab[0]}), jadi hasil pembaruannya tidak bisa dipastikan.", $this->sebab[1]);
        }
        $this->kabari(70, 'Membuka situs dari servernya, percobaan ' . ($kali + 1) . ' dari ' . self::COBA);
        sleep(3);
      }
      foreach ($sebelum as $alamat => $jawab) {
        $jawab['status'] < 500 || throw new Berhenti("$alamat sudah galat ({$jawab['status']}) sebelum diperbarui. Betulkan dulu situsnya.");
      }

      $this->tukar($r, $sebelum);
    } finally {
      hapusFolder($this->baru);
      hapusFolder("$this->folder/rumah");
    }
  }

  /** Folder "baru" harus terlihat seperti proyeknya, karena autoload mencari app/ dan database/ di sebelah vendor. */
  private function tautkan(): void
  {
    $dasar = dirname($this->k['tempat']['vendor']);
    foreach (array_diff(scandir($dasar), self::TIDAK_DITAUTKAN) as $nama) {
      is_link("$this->baru/$nama") || symlink("$dasar/$nama", "$this->baru/$nama");
    }
  }

  private function pasangSalinan(array $r): void
  {
    $terpasang = json_decode((string) file_get_contents("$this->baru/vendor/composer/installed.json"), true);
    // Autoload yang sudah dioptimalkan tidak boleh kembali menjadi biasa.
    $optimal = str_contains((string) @file_get_contents("$this->baru/vendor/composer/autoload_classmap.php"), "'Illuminate\\\\Support\\\\Str'");
    $hasil = $this->composerJalan([
      ...$r['composer']['perintah'], 'install', '--no-scripts', '--no-plugins', '--no-progress', '--no-interaction', '--no-ansi',
      ...(($terpasang['dev'] ?? true) ? [] : ['--no-dev']), ...($optimal ? ['--optimize-autoloader'] : []),
    ]);
    if ($hasil['kode'] !== 0) {
      throw new Berhenti('Versi barunya tidak bisa diunduh atau dipasang.', self::akhir($hasil['isi']));
    }

    $berkas = "$this->baru/vendor/composer/installed.json";
    $isi = preg_replace('~https://codeload\.github\.com/([\w.-]+/[\w.-]+)/legacy\.zip/([0-9a-f]{40})~', 'https://api.github.com/repos/$1/zipball/$2', (string) file_get_contents($berkas));
    file_put_contents($berkas, $isi);
    $kini = array_column(json_decode($isi, true)['packages'] ?? [], 'version', 'name');
    $dulu = array_column($terpasang['packages'] ?? [], 'version', 'name');
    [$sebelum, $sesudah] = [self::terpasang($terpasang), self::terpasang(json_decode($isi, true))];
    $diam = array_diff_key(array_diff_assoc($sebelum, $sesudah) + array_diff_assoc($sesudah, $sebelum), array_change_key_case(array_flip(array_column($r['ubah'], 'nama'))));
    if ($diam) {
      throw new Berhenti('Pemasangannya mengubah paket di luar daftar yang Anda setujui: ' . implode(', ', array_slice(array_keys($diam), 0, 5)) . '.');
    }
    foreach ($r['ubah'] as $u) {
      $ada = $u['dari'] === null || isset($dulu[$u['nama']]); // paket pengembangan tidak terpasang di server
      if ($ada && isset($kini[$u['nama']]) && ltrim($kini[$u['nama']], 'v') !== $u['ke']) {
        throw new Berhenti("$u[nama] terpasang versi {$kini[$u['nama']]}, seharusnya $u[ke].");
      }
      if (isset($dulu[$u['nama']]) && ! isset($kini[$u['nama']])) {
        throw new Berhenti("$u[nama] hilang dari hasil pemasangan.");
      }
    }
  }

  /** Nyalakan aplikasinya di proses lain, dengan paket lama lalu dengan yang baru. @return list<string> alamat yang dicoba */
  private function coba(): array
  {
    $lama = $this->nyalakan($this->k['tempat']['vendor']);
    if (isset($lama['galat']) || empty($lama['halaman'])) {
      throw new Berhenti('Aplikasinya tidak bisa dicoba dari terminal, jadi pembaruannya tidak dilanjutkan.', $lama['galat'] ?? $lama['isi'] ?? '');
    }
    $baru = $this->nyalakan("$this->baru/vendor");
    if (isset($baru['galat']) || empty($baru['halaman'])) {
      throw new Berhenti('Aplikasinya galat dengan paket baru, jadi tidak dipasang.', $baru['galat'] ?? $baru['isi'] ?? '');
    }
    foreach ($lama['halaman'] as $alamat => $status) {
      if (($baru['halaman'][$alamat] ?? 0) !== $status) {
        throw new Berhenti("Dengan paket baru, $alamat menjawab " . ($baru['halaman'][$alamat] ?? 'tidak ada') . ", padahal biasanya $status. Jadi tidak dipasang.");
      }
    }

    return array_keys($lama['halaman']);
  }

  private function nyalakan(string $vendor): array
  {
    $sementara = "$this->folder/uji-" . bin2hex(random_bytes(3));
    $hasil = $this->jalan([$this->k['php'], "$this->folder/uji.php", dirname($this->k['tempat']['vendor']), $vendor, $sementara, $this->k['situs']], 90);
    hapusFolder($sementara);
    $json = json_decode(substr((string) strstr($hasil['isi'], '#TW#'), 4), true);

    return is_array($json) ? $json : ['isi' => self::akhir($hasil['isi'])];
  }

  /**
   * Buka situsnya seperti pengunjung. Bukti bahwa jawabannya dari Laravel, bukan cache halaman: tanda rahasia yang hanya bisa
   * dibuat Threatwatch\Htaccess::jawab().
   *
   * @param  list<string>  $halaman
   * @return array<string, array{status: int, utuh: bool}>|null null = Laravel tidak menjawab; kenapanya di $sebab
   */
  private function luar(array $halaman, string $kunci = ''): ?array
  {
    $rahasia = bin2hex(random_bytes(20));
    $tanya = hash('sha256', $rahasia);
    $letak = dirname($this->folder) . "/letak-$tanya"; // satu berkas per pertanyaan: Threatwatch\Htaccess bisa bertanya di saat yang sama
    tulis($letak, $rahasia);
    $bukti = $this->buka('/' . trim($this->k['alamat'], '/') . '/letak-' . bin2hex(random_bytes(8)), $kunci, ["X-Threatwatch-Letak: $tanya"]);
    @unlink($letak);
    if (! $bukti) {
      return null;
    }
    if ($bukti['status'] !== 200 || ! hash_equals(hash_hmac('sha256', $bukti['isi'], $rahasia), $bukti['kepala']['x-threatwatch-tanda'] ?? '')) {
      $this->sebab = [self::sebab(0, $bukti['status'], isset($bukti['kepala']['cf-mitigated'])), ''];

      return null;
    }

    $hasil = [];
    foreach ($halaman as $alamat) {
      if (! $jawab = $this->buka($alamat . '?threatwatch=' . bin2hex(random_bytes(6)), $kunci)) {
        $this->sebab[0] = "$alamat {$this->sebab[0]}";

        return null;
      }
      $hasil[$alamat] = ['status' => $jawab['status'], 'utuh' => str_contains($jawab['isi'], '</html>')];
    }

    return $hasil;
  }

  /**
   * Yang dijawab 403 dibuka lagi dengan sambungan baru: server yang IP keluarnya berganti-ganti bisa ditolak di salah satunya saja.
   *
   * @return array{status: int, kepala: array<string, string>, isi: string}|null null = tidak ada jawaban; kenapanya di $sebab
   */
  private function buka(string $alamat, string $kunci = '', array $kepala = []): ?array
  {
    for ($kali = 1; ($jawab = $this->bukaSekali($alamat, $kunci, $kepala)) && $jawab['status'] === 403 && $kali < self::ULANG_403; $kali++) {
      usleep(200000);
    }

    return $jawab;
  }

  private function bukaSekali(string $alamat, string $kunci, array $kepala): ?array
  {
    $c = curl_init(rtrim($this->k['situs'], '/') . $alamat);
    $jawab = [];
    curl_setopt_array($c, [
      CURLOPT_RETURNTRANSFER => true, CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_TIMEOUT => 30, CURLOPT_USERAGENT => 'Threatwatch',
      CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0, // alamat sendiri; keaslian jawabannya dijamin tandanya
      CURLOPT_HTTPHEADER => ['Accept: text/html', 'Cache-Control: no-cache', ...($kunci ? ["X-Threatwatch-Pembaruan: $kunci"] : []), ...$kepala],
      CURLOPT_HEADERFUNCTION => function ($c, string $baris) use (&$jawab) {
        [$nama, $nilai] = explode(':', $baris, 2) + [1 => ''];
        $jawab[strtolower(trim($nama))] = trim($nilai);

        return strlen($baris);
      },
    ] + ($this->k['sambung'] ? [CURLOPT_CONNECT_TO => $this->k['sambung']] : []));
    $isi = curl_exec($c);
    if ($isi === false) {
      $this->sebab = [self::sebab(curl_errno($c)), curl_error($c)];

      return null;
    }

    return ['status' => curl_getinfo($c, CURLINFO_RESPONSE_CODE), 'kepala' => $jawab, 'isi' => $isi];
  }

  /** Kenapa situsnya tidak bisa dibuka dari servernya sendiri. $galat = nomor galat cURL; 0 = ada jawaban, tetapi bukan yang diharapkan. */
  private static function sebab(int $galat, int $status = 0, bool $cloudflare = false): string
  {
    return match (true) {
      $galat === 6 => 'nama domainnya tidak ditemukan',
      $galat === 7 => 'sambungannya ditolak',
      $galat === 28 => 'tidak dijawab sampai batas waktunya habis',
      $galat !== 0 => 'sambungannya terputus',
      $cloudflare => "dijawab $status oleh pemeriksaan bot Cloudflare",
      $status === 403 => 'dijawab 403, mungkin IP server ini sedang diblokir',
      $status === 200 => 'dijawab, tetapi bukan oleh aplikasi ini',
      default => "dijawab $status",
    };
  }

  /** Kenapa Composer tidak bisa menentukan versinya, dari tulisannya sendiri. */
  private static function sebabComposer(string $isi): string
  {
    return match (true) {
      preg_match('~temp(orary)? (directory|file)|No space left on device~i', $isi) === 1 => 'Composer tidak bisa menulis berkas sementaranya di server ini.',
      preg_match('~could not be resolved to an installable set~i', $isi) === 1 => 'Composer tidak menemukan susunan versi yang cocok dengan composer.json.',
      preg_match('~curl error|could not resolve host|could not be (fully loaded|downloaded)|failed to (download|open stream)|timed out~i', $isi) === 1 => 'Composer tidak bisa mengambil daftar paket dari packagist.org.',
      default => 'Composer berhenti sebelum versinya ditentukan.',
    };
  }

  /** Tukar vendor selama situsnya ditutup sebentar. Apa pun yang gagal di sini mengembalikan semuanya. */
  private function tukar(array $r, array $sebelum): void
  {
    $t = $this->k['tempat'];
    $this->kabari(74, 'Menukar paket');
    hapusCadangan($this->folder);
    $kunci = $this->tutup();

    try {
      sleep(3); // permintaan yang sedang berjalan diselesaikan dulu
      $cadangan = "$this->folder/cadangan";
      mkdir("$cadangan/cache", 0700, true);
      foreach ($t['cache'] as $nama => $berkas) {
        ! is_file($berkas) || salinBerkas($berkas, "$cadangan/cache/$nama.php") || throw new Berhenti('Cache Laravel tidak bisa dicadangkan.');
      }
      copy($t['lock'], "$cadangan/composer.lock") && sha1_file("$cadangan/composer.lock") === $r['lock'] || throw new Berhenti('composer.lock tidak bisa dicadangkan.');
      $folder = ['vendor/composer', 'vendor/bin', 'vendor/autoload.php', ...array_map(fn ($u) => "vendor/$u[nama]", $r['ubah'])];
      tulis("$cadangan/info.json", [
        'id' => $this->k['id'], 'waktu' => time(), 'jenis' => $r['jenis'], 'ubah' => $r['ubah'], 'folder' => $folder, 'tempat' => $t,
        'izin_lock' => fileperms($t['lock']) & 0777, 'sidik' => sidik("$this->baru/vendor"), 'darurat' => $r['darurat'], 'darurat_sampai' => time() + 86400, 'zona' => $this->k['zona'],
      ]);

      $this->pindah($t['vendor'], "$cadangan/vendor");
      $this->pindah("$this->baru/vendor", $t['vendor']);
      tulis($t['lock'], (string) file_get_contents("$this->baru/composer.lock.jadi"));
      @chmod($t['lock'], baca("$cadangan/info.json")['izin_lock']);
      array_map(fn ($berkas) => @unlink($berkas), $t['cache']);
      kosongkanTampilan($t['tampilan']);
      tulis("$this->folder/terima.json", $folder);

      if ($r['jenis'] === 'threatwatch') {
        $this->wajib(['migrate', '--force', '--realpath', "--path=$t[vendor]/" . self::SENDIRI . '/database/migrations'], 'Tabel Threatwatch tidak bisa diperbarui.');
      }
      // Cache Laravel hanya dibuat lagi bila sebelumnya memang dipakai.
      foreach (['config' => 'config:cache', 'events' => 'event:cache', 'routes' => 'route:cache'] as $nama => $perintah) {
        is_file("$cadangan/cache/$nama.php") && $this->wajib([$perintah], "php artisan $perintah gagal dengan paket baru.");
      }
      $this->artisan(['queue:restart'], 30); // pekerja antrean masih memegang kode lama

      $this->kabari(84, 'Membuka situs dari luar');
      $this->segarkan($kunci);
      $this->pastikan($sebelum, $kunci);
    } catch (\Throwable $e) {
      $this->pulihkan($kunci, $e);

      return;
    }

    @unlink("$this->folder/tukar.json");
    @unlink("$this->folder/rencana.json");
    $this->kabari(94, 'Menyelesaikan');
    $this->artisan(['threatwatch:update', '--langkah=selesai', '--hasil=baik'], 120);
    $this->selesai('baik');
  }

  private function pindah(string $dari, string $ke): void
  {
    @rename($dari, $ke) || throw new Berhenti("$dari tidak bisa dipindahkan ke $ke.");
  }

  /** Bandingkan dengan keadaan sebelum ditukar; diberi beberapa kesempatan karena OPcache bisa terlambat. */
  private function pastikan(array $sebelum, string $kunci): void
  {
    for ($kali = 1; ; $kali++) {
      $kini = $this->luar(array_keys($sebelum), $kunci);
      if ($kini === $sebelum) {
        return;
      }
      if ($kali === self::COBA) {
        break;
      }
      sleep(2);
    }

    $beda = array_filter(array_keys($sebelum), fn ($a) => ($kini[$a] ?? null) !== $sebelum[$a]);
    $alamat = reset($beda);
    throw new Berhenti($kini === null || $alamat === false
      ? "Laravel tidak menjawab setelah paketnya ditukar ({$this->sebab[0]})."
      : "$alamat menjawab {$kini[$alamat]['status']}" . ($kini[$alamat]['utuh'] ? '' : ' dan isinya tidak utuh') . ", sebelumnya {$sebelum[$alamat]['status']}.");
  }

  /** Tutup situsnya, dan pastikan index.php-nya benar-benar melewati pintu itu. @return string kunci untuk tetap bisa masuk */
  private function tutup(): string
  {
    $kunci = bin2hex(random_bytes(20));
    tulis("$this->folder/tukar.json", ['kunci' => $kunci, 'mulai' => time()]);
    pasangPintu($this->folder, $this->k['tempat']['pintu']);
    for ($kali = 0; $kali < 4; $kali++) {
      if ($this->ping($kunci)) {
        return $kunci;
      }
      sleep(1);
    }
    @unlink("$this->folder/tukar.json");
    lepasPintu($this->k['tempat']['pintu']);

    throw new Berhenti('Situs ini tidak bisa ditutup sementara: index.php-nya tidak memuat storage/framework/maintenance.php seperti bawaan Laravel.');
  }

  private function ping(string $kunci): bool
  {
    $jawab = $this->buka('/' . trim($this->k['alamat'], '/') . '/pembaruan-' . bin2hex(random_bytes(8)), $kunci, ['X-Threatwatch-Ping: 1']);

    return ($jawab['kepala']['x-threatwatch-pembaruan'] ?? '') === 'siap';
  }

  /** OPcache milik web tidak bisa dikosongkan dari terminal; permintaan web berikutnya yang mengerjakannya. */
  private function segarkan(string $kunci): void
  {
    touch("$this->folder/kosongkan");
    $this->ping($kunci);
    sleep(2);
  }

  private function pulihkan(string $kunci, \Throwable $sebab): void
  {
    $this->kabari(90, 'Mengembalikan paket yang lama');
    $rinci = $sebab instanceof Berhenti ? $sebab->rinci : '';
    try {
      kembalikan($this->folder, fn () => $this->segarkan($kunci));
    } catch (\Throwable $e) {
      $this->selesai('gagal', $sebab->getMessage() . ' Paket yang lama juga belum bisa dikembalikan: ' . $e->getMessage(), $rinci);

      return;
    }
    $this->catat(['galat' => $sebab->getMessage()]);
    $this->artisan(['threatwatch:update', '--langkah=selesai', '--hasil=kembali'], 120);
    $this->selesai('kembali', $sebab->getMessage(), $rinci);
  }

  // --- kembalikan

  private function kembalikan(): void
  {
    $info = cadangan($this->folder) ?? throw new Berhenti('Cadangannya sudah tidak ada.');
    if (sidik($info['tempat']['vendor']) !== $info['sidik']) {
      throw new Berhenti('Folder vendor sudah diganti sejak pembaruan itu, jadi cadangannya tidak cocok lagi.');
    }
    $this->catat(['ubah' => $info['ubah'], 'jenis' => $info['jenis']]);
    $this->kabari(30, 'Mengembalikan paket yang lama');
    $kunci = $this->tutup();
    sleep(2);
    kembalikan($this->folder, fn () => $this->segarkan($kunci));
    $this->kabari(85, 'Menyelesaikan');
    $this->artisan(['threatwatch:update', '--langkah=selesai', '--hasil=dikembalikan'], 120);
    $this->selesai('kembali');
  }

  // --- alat

  private function kabari(int $persen, string $tulisan, array $lain = []): void
  {
    $this->catat(compact('persen', 'tulisan') + $lain);
  }

  private function catat(array $ubah): void
  {
    catat($this->folder, $ubah);
  }

  private function selesai(string $hasil, ?string $galat = null, string $rinci = '', array $lain = []): void
  {
    $this->catat(['selesai' => $hasil, 'galat' => $galat, 'rinci' => $rinci, 'waktu' => time(), 'persen' => 100] + $lain);
  }

  private function tulisJson(string $berkas, object $isi): void
  {
    tulis($berkas, json_encode($isi, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . "\n");
  }

  private function wajib(array $perintah, string $pesan): void
  {
    $hasil = $this->artisan($perintah, 120);
    $hasil['kode'] === 0 || throw new Berhenti($pesan, self::akhir($hasil['isi']));
  }

  private function artisan(array $perintah, int $batas): array
  {
    return $this->jalan([$this->k['php'], dirname($this->k['tempat']['vendor']) . '/artisan', ...$perintah, '--no-interaction', '--no-ansi'], $batas);
  }

  /** Berkas sementaranya di folder ini juga: /tmp di hosting bisa penuh, atau tidak bisa ditulis oleh proses situs webnya. */
  private function composerJalan(array $perintah, array $lingkungan = [], int $batas = 600): array
  {
    $sementara = "$this->folder/" . self::SEMENTARA;
    is_dir($sementara) || mkdir($sementara, 0700, true);

    return $this->jalan($perintah, $batas, is_dir($this->baru) ? $this->baru : $this->folder, $lingkungan + [
      'TMPDIR' => $sementara, 'COMPOSER_HOME' => "$this->folder/rumah", 'COMPOSER_CACHE_DIR' => "$this->folder/rumah/cache", 'COMPOSER_ALLOW_SUPERUSER' => '1',
      'COMPOSER_VENDOR_DIR' => false, 'COMPOSER_BIN_DIR' => false, 'COMPOSER' => false, 'COMPOSER_NO_DEV' => false, 'COMPOSER_ROOT_VERSION' => false,
    ]);
  }

  /**
   * @param  array<string, string|false>  $lingkungan  false = dibuang
   * @return array{kode: int, isi: string}
   */
  private function jalan(array $perintah, int $batas, ?string $di = null, array $lingkungan = []): array
  {
    $semua = array_filter($lingkungan + getenv() + ['PATH' => '/usr/local/bin:/usr/bin:/bin'], fn ($nilai) => $nilai !== false);
    $keluaran = tempnam($this->folder, 'keluar');
    $proses = @proc_open($perintah, [['file', '/dev/null', 'r'], ['file', $keluaran, 'w'], ['file', $keluaran, 'a']], $pipa, $di ?? dirname($this->k['tempat']['vendor']), $semua);
    if (! $proses) {
      @unlink($keluaran);

      return ['kode' => 127, 'isi' => 'Perintahnya tidak bisa dijalankan.'];
    }
    $sampai = microtime(true) + $batas;
    while (($s = proc_get_status($proses))['running']) {
      if (microtime(true) > $sampai) {
        proc_terminate($proses, 9);
        $s['exitcode'] = 124;
        break;
      }
      usleep(50000);
    }
    proc_close($proses);
    $isi = (string) file_get_contents($keluaran);
    @unlink($keluaran);
    @file_put_contents($this->catatan, '$ ' . implode(' ', array_map(fn ($p) => basename($p), $perintah)) . "\n$isi\n[{$s['exitcode']}]\n\n", FILE_APPEND);

    return ['kode' => $s['exitcode'], 'isi' => $isi . ($s['exitcode'] === 124 ? "\nLebih dari $batas detik, jadi dihentikan." : '')];
  }

  private function unduh(string $alamat, string $ke): bool
  {
    $f = fopen($ke, 'w');
    $c = curl_init($alamat);
    curl_setopt_array($c, [
      CURLOPT_FILE => $f, CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 5, CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_TIMEOUT => 180,
      CURLOPT_FAILONERROR => true, CURLOPT_USERAGENT => 'laravel-threatwatch', CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
    ]);
    $baik = curl_exec($c);
    @file_put_contents($this->catatan, "unduh $alamat: " . ($baik ? 'baik' : curl_error($c)) . "\n\n", FILE_APPEND);

    return fclose($f) && $baik;
  }

  private static function akhir(string $isi): string
  {
    $isi = trim($isi);

    return strlen($isi) > 1500 ? trim((string) strstr(mb_strcut($isi, strlen($isi) - 1500), "\n")) : $isi; // mulai dari baris yang utuh
  }

  private static function ukuran(string $folder): int
  {
    $jumlah = 0;
    foreach (scandir($folder) ?: [] as $nama) {
      $alamat = "$folder/$nama";
      if ($nama !== '.' && $nama !== '..' && ! is_link($alamat)) {
        $jumlah += is_dir($alamat) ? self::ukuran($alamat) : (int) @filesize($alamat);
      }
    }

    return $jumlah;
  }
}

/** Salinan yang benar-benar terpisah. Waktu berkasnya ikut disalin, supaya OPcache hanya membaca ulang yang berubah. */
function salin(string $dari, string $ke): void
{
  @mkdir($ke, fileperms($dari) & 0777 | 0700) || throw new Berhenti("$ke tidak bisa dibuat.");
  foreach (scandir($dari) ?: [] as $nama) {
    if ($nama === '.' || $nama === '..') {
      continue;
    }
    [$asal, $tuju] = ["$dari/$nama", "$ke/$nama"];
    if (is_link($asal)) {
      $baik = symlink(readlink($asal), $tuju);
    } elseif (is_dir($asal)) {
      salin($asal, $tuju);
      $baik = true;
    } else {
      $baik = salinBerkas($asal, $tuju);
    }
    $baik || throw new Berhenti("$asal tidak bisa disalin. Periksa sisa ruang disknya.");
  }
}

// --- mulai

$perintah = $argv[1] ?? '';
$kunci = fopen(__DIR__ . '/kunci', 'ce'); // "e": composer yang dijalankan tidak ikut memegang kuncinya
for ($i = 0; ! $kunci || ! flock($kunci, LOCK_EX | LOCK_NB); $i++) {
  if (! $kunci || $i === 40) {
    fwrite(STDERR, "Pembaruan lain sedang berjalan.\n");
    exit(2);
  }
  usleep(100000);
}

if ($perintah === '--kembalikan') {
  if (! ($info = cadangan(__DIR__)) && ! is_file(__DIR__ . '/tukar.json')) {
    exit("Tidak ada cadangan untuk dikembalikan.\n");
  }
  if ($info && ! is_file(__DIR__ . '/tukar.json') && is_dir($info['tempat']['vendor']) && sidik($info['tempat']['vendor']) !== $info['sidik']) {
    fwrite(STDERR, "Folder vendor sudah diganti sejak pembaruan itu, jadi cadangannya tidak cocok lagi.\n");
    exit(1);
  }
  is_file(__DIR__ . '/tukar.json') || tulis(__DIR__ . '/tukar.json', ['kunci' => bin2hex(random_bytes(20)), 'mulai' => time()]);
  kembalikan(__DIR__, function () {
    touch(__DIR__ . '/kosongkan');
    sleep(2);
  });
  catat(__DIR__, ['kerja' => 'kembalikan', 'selesai' => 'kembali', 'galat' => null, 'waktu' => time()]);
  exit("Paket yang lama sudah dikembalikan.\n");
}

$kerja = baca(__DIR__ . '/kerja.json');
if (! $kerja || $kerja['id'] !== $perintah) {
  exit(3); // sudah diganti permintaan yang lebih baru
}
function_exists('posix_setsid') && @posix_setsid();
tulis(__DIR__ . '/keadaan.json', array_intersect_key($kerja, ['id' => 1, 'kerja' => 1, 'jenis' => 1, 'oleh' => 1]) + [
  'mulai' => time(), 'waktu' => time(), 'persen' => 1, 'tulisan' => 'Memulai', 'selesai' => null, 'galat' => null, 'rinci' => '', 'ubah' => [], 'manual' => [], 'composer' => null,
]);
(new Pekerja(__DIR__, $kerja))->jalankan();
