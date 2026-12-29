<?php

namespace Threatwatch\Tests;

use FilesystemIterator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase as Dasar;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;

use function Threatwatch\Pembaruan\hapusFolder;

require_once __DIR__ . '/../stubs/pembaruan/penyelamat.php';

/** Skrip pembaruannya dijalankan sungguhan di proyek kecil: composer dan artisan-nya tiruan, situsnya server PHP bawaan. */
class PekerjaTest extends Dasar
{
  private const COMPOSER = <<<'PHP'
    <?php
    // Tiruan: menaikkan versi menurut tiruan.json.
    $tuju = json_decode(file_get_contents(__DIR__ . '/tiruan.json'), true);
    if (in_array('--version', $argv)) { exit("Composer version {$tuju['composer']} 2026-01-01\n"); }
    file_put_contents(__DIR__ . '/sementara.log', "$argv[1] " . sys_get_temp_dir() . ' ' . getenv('TMPDIR') . ' ' . (file_put_contents(sys_get_temp_dir() . '/uji', 'x') ? 'bisa' : 'tidak') . "\n", FILE_APPEND);
    if (isset($tuju['galat'])) { echo $tuju['galat']; exit(2); }
    file_put_contents(__DIR__ . "/composer-$argv[1].log", implode(' ', array_slice($argv, 2)) . "\n" . file_get_contents('composer.json') . file_get_contents('composer.lock'));
    $lock = json_decode(file_get_contents('composer.lock'));
    if ($argv[1] === 'update') {
      foreach ($lock->packages as $i => $p) {
        if (array_key_exists($p->name, $tuju['paket'])) {
          if ($tuju['paket'][$p->name] === null) { unset($lock->packages[$i]); continue; }
          $p->version = $tuju['paket'][$p->name];
          $p->dist->reference = str_repeat('b', 40);
          $p->dist->url = str_replace(str_repeat('a', 40), str_repeat('b', 40), $p->dist->url);
        }
        unset($p->catatan);
      }
      $lock->packages = array_values($lock->packages);
      $lock->{'content-hash'} = 'sementara';
      file_put_contents('composer.lock', json_encode($lock));
      exit(0);
    }
    foreach ($lock->packages as $p) { @mkdir("vendor/$p->name", 0777, true); file_put_contents("vendor/$p->name/versi.php", "<?php return '$p->version';"); }
    file_put_contents('vendor/composer/installed.json', json_encode(['packages' => $lock->packages, 'dev' => false], JSON_UNESCAPED_SLASHES));
    PHP;

  private const SITUS = <<<'PHP'
    <?php
    if (is_file($m = '#SIMPANAN#/framework/maintenance.php')) { require $m; }
    $versi = require '#PROYEK#/vendor/contoh/paket/versi.php';
    if (isset($_SERVER['HTTP_X_THREATWATCH_LETAK'])) {
      if (is_file($tolak = '#SIMPANAN#/tolak') && ($sisa = (int) file_get_contents($tolak)) > 0) {
        file_put_contents($tolak, $sisa - 1);
        http_response_code(403);
        exit;
      }
      header('X-Threatwatch-Tanda: ' . hash_hmac('sha256', '{}', file_get_contents("#SIMPANAN#/framework/threatwatch/letak-$_SERVER[HTTP_X_THREATWATCH_LETAK]")));
      exit('{}');
    }
    $versi === '1.6.6' && http_response_code(500);
    echo "<html>versi $versi</html>";
    PHP;

  private string $dasar;

  private string $proyek;

  private string $folder;

  private string $situs;

  /** @var resource|null */
  private $server = null;

  private array $lingkungan = [];

  protected function setUp(): void
  {
    $this->dasar = sys_get_temp_dir() . '/tw-pekerja-' . bin2hex(random_bytes(5));
    $this->proyek = "{$this->dasar}/proyek";
    $this->folder = "{$this->dasar}/simpanan/framework/threatwatch/pembaruan";
    $sha = str_repeat('a', 40);
    $paket = fn (string $nama, string $versi, string $repo, array $lain = []) => ['name' => $nama, 'version' => $versi,
      'source' => ['type' => 'git', 'url' => "https://github.com/$repo.git", 'reference' => $sha],
      'dist' => ['type' => 'zip', 'url' => "https://api.github.com/repos/$repo/zipball/$sha", 'reference' => $sha, 'shasum' => '']] + $lain;
    $isi = ['packages' => [$paket('contoh/paket', '1.0.0', 'contoh/paket'), $paket('kantor/sendiri', 'v2.0.0', 'Kantor/Sendiri', ['catatan' => 'asli'])]];

    $this->tulis("{$this->proyek}/composer.json", json_encode(['require' => ['contoh/paket' => '^1.0'], 'scripts' => ['post-update-cmd' => 'hapus-semua'],
      'repositories' => [['type' => 'vcs', 'url' => 'git@github.com:kantor/sendiri.git'], ['type' => 'composer', 'url' => 'https://paket.contoh.id']]]));
    $this->tulis("{$this->proyek}/composer.lock", json_encode($isi + ['packages-dev' => [], 'content-hash' => 'asli', 'platform' => (object) []]));
    $this->tulis("{$this->proyek}/composer.phar", self::COMPOSER);
    $this->tulis("{$this->proyek}/artisan", '<?php file_put_contents(__DIR__ . "/artisan.log", implode(" ", array_slice($argv, 1)) . "\n", FILE_APPEND);');
    $this->tulis("{$this->proyek}/app/Berita.php", '<?php class Berita {}');
    $this->tulis("{$this->proyek}/vendor/contoh/paket/versi.php", "<?php return '1.0.0';");
    $this->tulis("{$this->proyek}/vendor/kantor/sendiri/versi.php", "<?php return 'v2.0.0';");
    $this->tulis("{$this->proyek}/vendor/composer/installed.json", json_encode($isi + ['dev' => false]));
    $this->tulis("{$this->proyek}/bootstrap/cache/packages.php", '<?php return ["lama"];');
    $this->tulis("{$this->proyek}/bootstrap/cache/config.php", '<?php return ["lama"];');
    $this->tulis("{$this->proyek}/public/index.php", strtr(self::SITUS, ['#SIMPANAN#' => "{$this->dasar}/simpanan", '#PROYEK#' => $this->proyek]));
    $this->tulis("{$this->dasar}/simpanan/framework/views/abc.php", 'tampilan lama');
    $this->tulis("{$this->dasar}/alat/unzip", "#!/bin/sh\nexit 0\n");
    chmod("{$this->dasar}/alat/unzip", 0755);
    foreach (['pembaru.php', 'penyelamat.php'] as $nama) {
      $this->tulis("{$this->folder}/$nama", file_get_contents(__DIR__ . "/../stubs/pembaruan/$nama"));
    }
    $this->tulis("{$this->folder}/uji.php", '<?php echo "galat biasa\n#TW#", json_encode(["halaman" => ["/" => 200]]);');
    $this->tiru('1.1.0');
  }

  protected function tearDown(): void
  {
    if ($this->server) {
      proc_terminate($this->server, 9);
      proc_close($this->server);
    }
    hapusFolder($this->dasar);
  }

  public function test_rencana_tidak_mengubah_situsnya(): void
  {
    $awal = $this->sidik();
    $s = $this->jalankan('rencana');

    $this->assertSame(['siap', null], [$s['selesai'], $s['galat']]);
    $this->assertSame([['nama' => 'contoh/paket', 'dari' => '1.0.0', 'ke' => '1.1.0']], $s['ubah']);
    $this->assertSame([['nama' => 'kantor/lain', 'versi' => '0', 'aman' => null]], $s['manual'], 'belum ada perbaikannya');
    $this->assertSame('Composer 2.8.1 milik server', $s['composer']);
    $this->assertSame($awal, $this->sidik());

    [$perintah, $json] = explode("\n", file_get_contents("{$this->proyek}/composer-update.log"), 2);
    $this->assertStringStartsWith('contoh/paket kantor/lain --minimal-changes --no-install', $perintah);
    $this->assertStringNotContainsString('hapus-semua', $json, 'skrip composer.json tidak ikut dijalankan');
    $this->assertStringNotContainsString('"vcs"', $json);
    $this->assertStringContainsString('https://paket.contoh.id', $json);
    $this->assertStringContainsString('"asli"', $json, 'repo sendiri dikunci dari composer.lock');
  }

  public static function ditolak(): array
  {
    return [
      'turun' => ['0.9.0', 'akan berpindah dari 1.0.0 ke 0.9.0'],
      'versi besar' => ['2.0.0', 'akan melompat dari 1.0.0 ke 2.0.0'],
      'cabang' => ['dev-main', 'akan berpindah dari 1.0.0 ke dev-main'],
      'dibuang' => [null, 'membuang paket contoh/paket'],
      'isinya diganti' => ['1.0.0', 'Isi contoh/paket 1.0.0 di sumbernya tidak sama lagi'],
    ];
  }

  #[DataProvider('ditolak')]
  public function test_susunan_versi_yang_ditolak(?string $versi, string $sebab): void
  {
    $this->tiru($versi);
    $s = $this->jalankan('rencana');

    $this->assertSame('gagal', $s['selesai']);
    $this->assertStringContainsString($sebab, $s['galat']);
    $this->assertStringEndsWith('Situsnya tidak berubah.', $s['galat']);
  }

  public function test_perbaikan_yang_belum_diizinkan_ditulis_manual(): void
  {
    $s = $this->jalankan('rencana', ['paket' => [['nama' => 'contoh/paket', 'versi' => '1.0.0', 'aman' => '2.3.0'], ['nama' => 'kantor/sendiri', 'versi' => '2.0.0', 'aman' => 'di atas 2.0']]]);

    $this->assertSame([['nama' => 'contoh/paket', 'versi' => '1.1.0', 'aman' => '2.3.0'], ['nama' => 'kantor/sendiri', 'versi' => '2.0.0', 'aman' => 'di atas 2.0']], $s['manual']);
  }

  public function test_dipasang_lalu_dikembalikan_lewat_link_darurat(): void
  {
    $this->nyalakan();
    $awal = $this->sidik();
    $lock = file_get_contents("{$this->proyek}/composer.lock");
    $rencana = $this->jalankan('rencana');
    $s = $this->jalankan('pasang', ['rencana' => $rencana['id']]);

    $this->assertSame(['baik', null], [$s['selesai'], $s['galat']], $s['rinci']);
    $this->assertSame([200, '<html>versi 1.1.0</html>'], $this->buka('/'));
    $this->assertStringContainsString('codeload.github.com/contoh/paket/legacy.zip/' . str_repeat('b', 40), file_get_contents("{$this->proyek}/composer-install.log"), 'diunduh tanpa jatah API');
    $this->assertStringContainsString('--no-dev', file_get_contents("{$this->proyek}/composer-install.log"));
    $kini = json_decode(file_get_contents("{$this->proyek}/composer.lock"), true);
    $this->assertSame('asli', $kini['content-hash']);
    $this->assertSame('https://api.github.com/repos/contoh/paket/zipball/' . str_repeat('b', 40), $kini['packages'][0]['dist']['url']);
    $this->assertSame(json_decode($lock, true)['packages'][1], $kini['packages'][1], 'paket lain ditulis persis seperti semula');
    $this->assertStringNotContainsString('codeload', file_get_contents("{$this->proyek}/vendor/composer/installed.json"));
    $this->assertFileDoesNotExist("{$this->proyek}/bootstrap/cache/packages.php");
    $this->assertFileDoesNotExist("{$this->dasar}/simpanan/framework/views/abc.php");
    $this->assertDirectoryDoesNotExist("{$this->folder}/baru");
    $this->assertFileExists("{$this->proyek}/app/Berita.php", 'yang ditautkan ke salinannya tidak ikut terhapus');
    $this->assertSame(['threatwatch:update --langkah=periksa', 'config:cache', 'queue:restart', 'threatwatch:update --langkah=selesai --hasil=baik'],
      array_map(fn ($b) => str_replace(' --no-interaction --no-ansi', '', $b), file("{$this->proyek}/artisan.log", FILE_IGNORE_NEW_LINES)));

    // Laravel mati total: link daruratnya tetap bekerja.
    unlink("{$this->proyek}/vendor/contoh/paket/versi.php");
    $link = "/threatwatch?threatwatch-kembalikan=$rencana[darurat]";
    sleep(3); // OPcache masih memegang berkas yang baru dihapus selama 2 detik
    $this->assertSame(500, $this->buka('/')[0]);
    $this->assertSame(500, $this->buka('/threatwatch?threatwatch-kembalikan=salah', post: true)[0]);
    [$status, $isi] = $this->buka($link);
    $this->assertSame(200, $status);
    $this->assertStringContainsString('contoh/paket kembali dari 1.1.0 ke 1.0.0', $isi);
    $this->assertStringContainsString('Ya, kembalikan', $isi);
    $this->assertStringContainsString((new \DateTime('now', new \DateTimeZone('Asia/Makassar')))->format('d/m/Y'), $isi);
    $this->assertStringContainsString('Ya, kembalikan', $this->buka($link, post: true, yakin: false)[1]);
    $this->assertSame(500, $this->buka('/')[0], 'tanpa konfirmasi belum ada yang dikembalikan');
    unlink("{$this->folder}/keadaan.json"); // hasilnya sudah ditutup di dasbor
    $this->assertStringContainsString('Sudah dikembalikan', $this->buka($link, post: true)[1]);
    $this->assertSame(['kembali', 'paket', '1.1.0'], [($k = json_decode(file_get_contents("{$this->folder}/keadaan.json"), true))['selesai'], $k['jenis'], $k['ubah'][0]['ke']]);
    $this->assertSame([200, '<html>versi 1.0.0</html>'], $this->buka('/'));
    $this->assertSame($awal, $this->sidik());
    $this->assertFileDoesNotExist("{$this->dasar}/simpanan/framework/maintenance.php");
    $this->assertDirectoryDoesNotExist("{$this->folder}/cadangan");
  }

  public function test_situs_yang_galat_setelah_ditukar_dikembalikan_sendiri(): void
  {
    $this->nyalakan();
    $awal = $this->sidik();
    $this->tiru('1.6.6');
    $s = $this->jalankan('pasang', ['rencana' => $this->jalankan('rencana')['id']]);

    $this->assertSame(['kembali', '/ menjawab 500, sebelumnya 200.'], [$s['selesai'], $s['galat']]);
    $this->assertSame($awal, $this->sidik());
    $this->assertSame([200, '<html>versi 1.0.0</html>'], $this->buka('/'));
  }

  public function test_situs_yang_belum_menjawab_dicoba_tiga_kali_lalu_sebabnya_ditulis(): void
  {
    $this->nyalakan();
    $awal = $this->sidik();
    $this->tulis("{$this->dasar}/simpanan/tolak", '18');
    $s = $this->jalankan('pasang', ['rencana' => $this->jalankan('rencana')['id']]);

    $this->assertSame(['gagal', 'Situs ini tidak bisa dibuka dari servernya sendiri setelah 3 kali dicoba (dijawab 403, mungkin IP server ini sedang diblokir), jadi hasil pembaruannya tidak bisa dipastikan. Situsnya tidak berubah.'], [$s['selesai'], $s['galat']]);
    $this->assertSame($awal, $this->sidik());
    $this->assertFileDoesNotExist("{$this->dasar}/simpanan/framework/maintenance.php", 'situsnya tidak pernah ditutup');

    $this->tulis("{$this->dasar}/simpanan/tolak", '17');
    $s = $this->jalankan('pasang', ['rencana' => $this->jalankan('rencana')['id']]);
    $this->assertSame(['baik', null], [$s['selesai'], $s['galat']], 'terbuka pada percobaan ketiga, permintaan keenam');
    $this->assertSame([], glob("{$this->dasar}/simpanan/framework/threatwatch/letak-*"));
  }

  /** Server yang IP keluarnya berganti-ganti, dan salah satunya ditolak: sebelum paketnya ditukar, dan sesudahnya. */
  public function test_sebagian_sambungan_yang_ditolak_tidak_membatalkan(): void
  {
    $this->nyalakan();
    $indeks = "{$this->proyek}/public/index.php";
    $this->tulis($indeks, str_replace("<?php\n", "<?php\nfile_put_contents(\$n = '{$this->dasar}/simpanan/urut', \$u = (int) @file_get_contents(\$n) + 1);\nif (\$u % 5 < 3) { http_response_code(403); exit; }\n", file_get_contents($indeks), $kali));
    $this->assertSame(1, $kali);
    $s = $this->jalankan('pasang', ['rencana' => $this->jalankan('rencana')['id']]);

    $this->assertSame(['baik', null], [$s['selesai'], $s['galat']]);
    $this->assertSame("<?php return '1.1.0';", file_get_contents("{$this->proyek}/vendor/contoh/paket/versi.php"));
  }

  public static function galatComposer(): array
  {
    return [
      'folder sementara' => ["PHP temp directory (/tmp) does not exist or is not writable to Composer.\n  curl_multi_exec(): Unable to create temporary file, Check permissions in te", 'Composer tidak bisa menulis berkas sementaranya di server ini.'],
      'disk penuh' => ["Loading composer repositories\n  Write of 516096 bytes failed with errno=28 No space left on device", 'Composer tidak bisa menulis berkas sementaranya di server ini.'],
      'versi' => ["Your requirements could not be resolved to an installable set of packages.\n  Problem 1", 'Composer tidak menemukan susunan versi yang cocok dengan composer.json.'],
      'sambungan' => ['The "https://repo.packagist.org/packages.json" file could not be downloaded: curl error 6: Could not resolve host', 'Composer tidak bisa mengambil daftar paket dari packagist.org.'],
      'lain' => ['Fatal error: apa saja', 'Composer berhenti sebelum versinya ditentukan.'],
    ];
  }

  #[DataProvider('galatComposer')]
  public function test_sebab_composer_gagal_ditulis_apa_adanya(string $tulisan, string $judul): void
  {
    $this->tulis("{$this->proyek}/tiruan.json", json_encode(['composer' => '2.8.1', 'paket' => [], 'galat' => $tulisan]));
    $s = $this->jalankan('rencana');

    $this->assertSame(['gagal', "$judul Situsnya tidak berubah."], [$s['selesai'], $s['galat']]);
    $this->assertSame($tulisan, $s['rinci']);
  }

  public function test_berkas_sementara_composer_di_folder_sendiri(): void
  {
    // php.ini server yang menetapkan foldernya sendiri mengalahkan TMPDIR.
    $this->tulis("{$this->dasar}/ini/hosting.ini", "sys_temp_dir=/tidak-ada\n");
    $this->lingkungan = ['PHP_INI_SCAN_DIR' => ":{$this->dasar}/ini"];
    $this->nyalakan();
    $this->assertSame('baik', $this->jalankan('pasang', ['rencana' => $this->jalankan('rencana')['id']])['selesai']);

    $tempat = "{$this->folder}/rumah/sementara";
    $this->assertSame(["update $tempat $tempat bisa", "install $tempat $tempat bisa"], file("{$this->proyek}/sementara.log", FILE_IGNORE_NEW_LINES));
    $this->assertDirectoryDoesNotExist("{$this->folder}/rumah");
  }

  public function test_situs_yang_mati_ditulis_sebabnya(): void
  {
    $s = $this->jalankan('pasang', ['rencana' => $this->jalankan('rencana')['id']]); // server webnya tidak dinyalakan

    $this->assertSame('gagal', $s['selesai']);
    $this->assertStringContainsString('setelah 3 kali dicoba (sambungannya ditolak)', $s['galat']);
    $this->assertStringContainsString('127.0.0.1', $s['rinci'], 'pesan asli cURL');
  }

  public function test_proses_yang_mati_di_antara_dua_penukaran(): void
  {
    $this->nyalakan();
    $awal = $this->sidik();
    $this->cadangkan();
    rename("{$this->proyek}/vendor", "{$this->folder}/cadangan/vendor");
    $this->tulis("{$this->folder}/tukar.json", json_encode(['kunci' => 'rahasia', 'mulai' => time()]));

    // Selama prosesnya masih hidup, pengunjung melihat halaman tunggu.
    $kunci = fopen("{$this->folder}/kunci", 'c');
    flock($kunci, LOCK_EX);
    [$status, $isi] = $this->buka('/');
    $this->assertSame(503, $status);
    $this->assertStringContainsString('Situs sedang diperbarui', $isi);
    $this->assertSame(500, $this->buka('/', ['X-Threatwatch-Pembaruan: rahasia'])[0], 'prosesnya sendiri boleh lewat');
    fclose($kunci);

    $this->assertSame([200, '<html>versi 1.0.0</html>'], $this->buka('/'));
    $this->assertSame($awal, $this->sidik());
    $s = json_decode(file_get_contents("{$this->folder}/keadaan.json"), true);
    $this->assertSame(['kembali', 'Prosesnya terputus saat paketnya ditukar.'], [$s['selesai'], $s['galat']]);
  }

  public function test_dikembalikan_dari_terminal_tanpa_laravel(): void
  {
    $awal = $this->sidik();
    $this->cadangkan();
    rename("{$this->proyek}/vendor", "{$this->folder}/cadangan/vendor");
    $this->tulis("{$this->proyek}/vendor/composer/installed.json", 'baru');

    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("{$this->folder}/pembaru.php") . ' --kembalikan 2>&1', $keluaran, $kode);
    $this->assertSame([0, ['Paket yang lama sudah dikembalikan.']], [$kode, $keluaran]);
    $this->assertSame($awal, $this->sidik());
  }

  public function test_vendor_yang_sudah_diunggah_ulang_tidak_ditimpa(): void
  {
    $this->nyalakan();
    $this->cadangkan();
    mkdir("{$this->folder}/cadangan/vendor");
    $this->tulis("{$this->dasar}/simpanan/framework/maintenance.php", '<?php require_once ' . var_export("{$this->folder}/penyelamat.php", true) . '; \Threatwatch\Pembaruan\jaga(' . var_export($this->folder, true) . ');');
    $awal = $this->sidik(); // vendor ini bukan hasil pembaruan yang dicadangkan

    $this->assertStringContainsString('Folder vendor sudah diganti', $this->buka('/threatwatch?threatwatch-kembalikan=darurat', post: true)[1]);
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("{$this->folder}/pembaru.php") . ' --kembalikan 2>&1', $keluaran, $kode);
    $this->assertSame(1, $kode);
    $this->assertSame($awal, $this->sidik());

    // Lewat 24 jam linknya tidak berlaku, dan pintunya hilang sendiri.
    $this->cadangkan(sampai: time() - 1);
    $this->assertSame([200, '<html>versi 1.0.0</html>'], $this->buka('/threatwatch?threatwatch-kembalikan=darurat', post: true));
    $this->assertFileDoesNotExist("{$this->dasar}/simpanan/framework/maintenance.php");
  }

  public function test_index_tanpa_halaman_pemeliharaan_tidak_ditukar(): void
  {
    $index = "{$this->proyek}/public/index.php";
    $this->tulis($index, str_replace("framework/maintenance.php'", "framework/lain.php'", file_get_contents($index)));
    $this->nyalakan();
    $awal = $this->sidik();
    $s = $this->jalankan('pasang', ['rencana' => $this->jalankan('rencana')['id']]);

    $this->assertSame('gagal', $s['selesai']);
    $this->assertStringContainsString('storage/framework/maintenance.php', $s['galat']);
    $this->assertSame($awal, $this->sidik());
    $this->assertFileDoesNotExist("{$this->folder}/tukar.json");
  }

  public function test_rencana_yang_basi_ditolak(): void
  {
    $rencana = $this->jalankan('rencana');
    file_put_contents("{$this->proyek}/composer.lock", "\n", FILE_APPEND);

    $this->assertStringContainsString('sudah berubah sejak daftarnya dibuat', $this->jalankan('pasang', ['rencana' => $rencana['id']])['galat']);
  }

  public function test_vendor_yang_tidak_seiring_dengan_composer_lock_ditolak(): void
  {
    $terpasang = "{$this->proyek}/vendor/composer/installed.json";
    $isi = file_get_contents($terpasang);
    file_put_contents($terpasang, str_replace('v2.0.0', 'v2.1.0', $isi)); // vendor diunggah, composer.lock-nya tertinggal
    $s = $this->jalankan('rencana');

    $this->assertSame('gagal', $s['selesai']);
    $this->assertStringContainsString('tidak seiring: kantor/sendiri terpasang v2.1.0, di composer.lock v2.0.0.', $s['galat']);
    $this->assertFileDoesNotExist("{$this->proyek}/composer-update.log");

    file_put_contents($terpasang, preg_replace('~a{40}~', str_repeat('c', 40), $isi));
    $s = $this->jalankan('rencana');
    $this->assertStringContainsString('contoh/paket terpasang 1.0.0, di composer.lock 1.0.0 dari commit lain.', $s['galat']);
    $this->assertStringContainsString('kantor/sendiri', $s['rinci']);

    // Paket pengembangan memang tidak ada di server.
    file_put_contents($terpasang, $isi);
    $lock = json_decode(file_get_contents("{$this->proyek}/composer.lock"), true);
    $lock['packages-dev'] = [['name' => 'contoh/uji', 'version' => '1.0.0', 'dist' => ['type' => 'zip', 'url' => 'https://contoh.id/a.zip', 'reference' => 'x']]];
    file_put_contents("{$this->proyek}/composer.lock", json_encode($lock));
    $this->assertSame('siap', $this->jalankan('rencana')['selesai']);
  }

  public function test_perubahan_di_luar_daftar_dibatalkan(): void
  {
    $rencana = $this->jalankan('rencana');
    $semula = $this->sidik();
    $composer = "{$this->proyek}/composer.phar";
    file_put_contents($composer, str_replace("foreach (\$lock->packages as \$p) { @mkdir", "\$lock->packages[1]->version = 'v1.0.0';\nforeach (\$lock->packages as \$p) { @mkdir", file_get_contents($composer), $kali));
    $this->assertSame(1, $kali);
    $s = $this->jalankan('pasang', ['rencana' => $rencana['id']]);

    $this->assertSame('gagal', $s['selesai']);
    $this->assertStringContainsString('di luar daftar yang Anda setujui: kantor/sendiri.', $s['galat']);
    $this->assertSame($semula, $this->sidik());
  }

  // --- alat

  private function tiru(?string $versi): void
  {
    $this->tulis("{$this->proyek}/tiruan.json", json_encode(['composer' => '2.8.1', 'paket' => ['contoh/paket' => $versi]]));
  }

  private function jalankan(string $kerja, array $lain = []): array
  {
    $id = bin2hex(random_bytes(4));
    $this->tulis("{$this->folder}/kerja.json", json_encode($lain + ['id' => $id, 'kerja' => $kerja, 'jenis' => 'paket', 'oleh' => 'admin', 'php' => PHP_BINARY, 'tempat' => $this->tempat(),
      'situs' => $this->situs ?? 'http://127.0.0.1:9', 'alamat' => 'threatwatch', 'sambung' => null, 'zona' => 'Asia/Makassar', 'paket' => [['nama' => 'contoh/paket', 'versi' => '1.0.0', 'aman' => '1.1.0'], ['nama' => 'kantor/lain', 'versi' => '1.0.0', 'aman' => null]]]));
    $proses = proc_open([PHP_BINARY, "{$this->folder}/pembaru.php", $id], [1 => ['file', "{$this->dasar}/keluaran.txt", 'w'], 2 => ['file', "{$this->dasar}/keluaran.txt", 'a']], $pipa, null, $this->lingkungan + ['PATH' => "{$this->dasar}/alat:/usr/bin:/bin"]);
    proc_close($proses);
    $s = json_decode((string) @file_get_contents("{$this->folder}/keadaan.json"), true);
    $this->assertSame($id, $s['id'] ?? null, (string) file_get_contents("{$this->dasar}/keluaran.txt"));

    return $s;
  }

  private function tempat(): array
  {
    $cache = "{$this->proyek}/bootstrap/cache";

    return ['vendor' => "{$this->proyek}/vendor", 'lock' => "{$this->proyek}/composer.lock", 'json' => "{$this->proyek}/composer.json",
      'cache' => ['packages' => "$cache/packages.php", 'services' => "$cache/services.php", 'config' => "$cache/config.php", 'routes' => "$cache/routes-v7.php", 'events' => "$cache/events.php"],
      'tampilan' => "{$this->dasar}/simpanan/framework/views", 'pintu' => "{$this->dasar}/simpanan/framework/maintenance.php"];
  }

  /** Cadangan seperti yang dibuat tepat sebelum vendor-nya dipindahkan; vendor barunya berisi installed.json "baru". */
  private function cadangkan(?int $sampai = null): void
  {
    $this->tulis("{$this->dasar}/simpanan/framework/maintenance.php", '<?php require_once ' . var_export("{$this->folder}/penyelamat.php", true) . '; \Threatwatch\Pembaruan\jaga(' . var_export($this->folder, true) . ');');
    foreach (['packages', 'config'] as $nama) {
      $this->tulis("{$this->folder}/cadangan/cache/$nama.php", file_get_contents($this->tempat()['cache'][$nama]));
    }
    $this->tulis("{$this->folder}/cadangan/composer.lock", file_get_contents("{$this->proyek}/composer.lock"));
    $this->tulis("{$this->folder}/cadangan/info.json", json_encode(['id' => 'x', 'waktu' => time(), 'jenis' => 'paket', 'ubah' => [], 'folder' => ['vendor/composer'], 'tempat' => $this->tempat(),
      'izin_lock' => 0644, 'sidik' => sha1('baru'), 'darurat' => 'darurat', 'zona' => 'Asia/Makassar', 'darurat_sampai' => $sampai ?? time() + 60]));
  }

  private function nyalakan(): void
  {
    $s = stream_socket_server('tcp://127.0.0.1:0');
    $alamat = stream_socket_get_name($s, false);
    fclose($s);
    $this->situs = "http://$alamat";
    $this->server = proc_open([PHP_BINARY, '-d', 'display_errors=0', '-S', $alamat, '-t', "{$this->proyek}/public", "{$this->proyek}/public/index.php"],
      [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipa);
    for ($i = 0; $i < 100 && $this->buka('/')[0] === 0; $i++) {
      usleep(50000);
    }
  }

  /** @return array{int, string} */
  private function buka(string $alamat, array $kepala = [], bool $post = false, bool $yakin = true): array
  {
    $c = curl_init($this->situs . $alamat);
    curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => $kepala, CURLOPT_TIMEOUT => 20] + ($post ? [CURLOPT_POSTFIELDS => $yakin ? 'yakin=1' : 'a=1'] : []));
    $isi = (string) curl_exec($c);

    return [curl_getinfo($c, CURLINFO_RESPONSE_CODE), $isi];
  }

  /** Isi vendor, composer.lock, dan cache Laravel. @return array<string, string> */
  private function sidik(): array
  {
    $sidik = ['composer.lock' => sha1_file("{$this->proyek}/composer.lock")];
    foreach (['vendor', 'bootstrap'] as $folder) {
      foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$this->proyek}/$folder", FilesystemIterator::SKIP_DOTS)) as $berkas) {
        $sidik[substr($berkas->getPathname(), strlen($this->proyek))] = sha1_file($berkas->getPathname());
      }
    }
    ksort($sidik);

    return $sidik;
  }

  private function tulis(string $berkas, string $isi): void
  {
    is_dir(dirname($berkas)) || mkdir(dirname($berkas), 0755, true);
    file_put_contents($berkas, $isi);
  }
}
