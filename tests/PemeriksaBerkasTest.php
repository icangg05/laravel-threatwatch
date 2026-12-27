<?php

namespace Threatwatch\Tests;

use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;
use PHPUnit\Framework\Attributes\DataProvider;
use Threatwatch\Pemeriksa;
use Threatwatch\PemeriksaBerkas;
use Threatwatch\Telegram;

class PemeriksaBerkasTest extends TestCase
{
  private const SAMARAN = <<<'PHP'
    <?php
    $userAgent = strtolower($_SERVER['HTTP_USER_AGENT'] ?? '');
    $referer = strtolower($_SERVER['HTTP_REFERER'] ?? '');
    if ($uri == '/' && (strpos($userAgent, 'bot') !== false || strpos($userAgent, 'google') !== false || strpos($referer, 'google') !== false)) {
        echo file_get_contents('isi.txt');
        exit();
    }
    ?>

    PHP;

  private string $proyek;

  protected function setUp(): void
  {
    parent::setUp();
    $this->withoutMiddleware([ValidateCsrfToken::class]);
    Sleep::fake();
    Http::fake(['api.telegram.org/*' => Http::response(['ok' => true, 'result' => ['chat' => ['title' => 'Kanal Uji']]]), '*' => Http::response('', 500)]);

    // Proyek dan folder domainnya terpisah, seperti di cPanel; folder public berupa tautan ke sana.
    $dasar = realpath(sys_get_temp_dir()) . '/tw-berkas-' . bin2hex(random_bytes(5));
    $this->proyek = "$dasar/proyek";
    $this->isi('app/Models/Berita.php', '<?php class Berita {}');
    $this->isi('vendor/contoh/paket/src/Alat.php', '<?php class Alat { function jalan($x) { return eval($x); } }');
    $this->isi('.env', "APP_KEY=rahasia-sekali\n");
    $this->isi('../public_html/index.php', '<?php require "../proyek/vendor/autoload.php";');
    $this->isi('../public_html/.htaccess', "RewriteEngine On\nAddHandler application/x-httpd-ea-php83 .php .php8 .phtml\n");
    $this->isi('../public_html/build/app.js', 'console.log(1)');
    symlink("$dasar/public_html", "{$this->proyek}/public");
    $this->app->setBasePath($this->proyek);
    $this->app->usePublicPath("{$this->proyek}/public");
    File::makeDirectory(storage_path('app/public/foto'), recursive: true);
  }

  protected function tearDown(): void
  {
    File::deleteDirectory(dirname($this->proyek));
    parent::tearDown();
  }

  public static function berbahaya(): array
  {
    $gambar = str_repeat("\xFF\xD8\xFF\xE0 gambar ", 8000);

    return [
      'skrip di unggahan' => ['unggahan', 'storage:foto/kucing.php', '<?php echo "halo";'],
      'akhiran ganda' => ['unggahan', 'storage:foto/kucing.php.jpg', '<?php echo "halo";'],
      'php di awal gambar' => ['gambar', 'storage:foto/kucing.jpg', "GIF89a<?php echo 1; ?>$gambar"],
      'php di akhir gambar besar' => ['gambar', 'storage:foto/besar.jpg', "$gambar<?php echo 1;"],
      'skrip asing' => ['asing', '../public_html/slot/index.php', '<?php echo "halo";'],
      'penerima unggahan' => ['pengunggah', '../public_html/x_ai.php', "<?php if (isset(\$_FILES['f'])) move_uploaded_file(\$_FILES['f']['tmp_name'], basename(\$_FILES['f']['name'])); ?> <form method=POST enctype=multipart/form-data><input type=file name=f>"],
      'penulis berkas' => ['pengunggah', 'storage:foto/tulis.php', '<?php file_put_contents(basename($_GET["n"]), $_POST["isi"]);'],
      'halaman khusus bot' => ['samaran', '../public_html/toko/index.php', self::SAMARAN . '<?php echo "toko";'],
      'halaman khusus google di situs ini' => ['samaran', '../public_html/index.php', '<?php if (stripos($_SERVER["HTTP_REFERER"], "google.") !== false) die(file_get_contents("https://contoh.test/a"));'],
      'halaman khusus bot lewat include' => ['samaran', 'app/f.php', '<?php if (preg_match("/googlebot|bingbot/i", $_SERVER["HTTP_USER_AGENT"])) { include "home.html"; exit; }'],
      'fungsi dari daftar' => ['webshell', 'app/g.php', '<?php include($u);$x[0]($x[7])($t);'],
      'eval tersembunyi' => ['webshell', 'app/Models/Lama.php', '<?php @eval(gzinflate(base64_decode("xx")));'],
      'eval kiriman' => ['webshell', 'vendor/contoh/paket/src/cache.php', '<?php eval($_POST["x"]);'],
      'perintah kiriman' => ['webshell', 'bootstrap/cache/config.php', '<?php system($_GET[\'c\']);'],
      'fungsi dari kiriman' => ['webshell', 'app/a.php', '<?php $_GET["f"]($_GET["x"]);'],
      'include kiriman' => ['webshell', 'app/b.php', '<?php include $_REQUEST["p"];'],
      'nama disamarkan' => ['webshell', 'app/c.php', '<?php $a = ${"\x47\x4c\x4f\x42\x41\x4c\x53"}["x"];'],
      'teks acak dijalankan' => ['webshell', 'app/d.php', '<?php $k = "' . str_repeat('QUJD', 600) . '"; eval($k);'],
      'header dijalankan' => ['webshell', 'app/e.php', '<?php passthru($_SERVER["HTTP_X_CMD"]);'],
      'webshell di folder web' => ['webshell', '../public_html/.well-known/a.php', '<?php shell_exec($_COOKIE["a"]);'],
      'gambar jadi php' => ['htaccess', 'storage:.htaccess', "AddType application/x-httpd-php .jpg\n"],
      'gambar jadi php lewat files' => ['htaccess', '../public_html/img/.htaccess', "<FilesMatch \"\\.png$\">\n  SetHandler application/x-httpd-php\n</FilesMatch>\n"],
      'dialihkan dari google' => ['htaccess', '../public_html/x/.htaccess', "RewriteCond %{HTTP_REFERER} google [NC]\nRewriteRule ^ https://contoh.test/ [R,L]\n"],
      'berkas disisipkan' => ['htaccess', '../public_html/.user.ini', 'auto_prepend_file=/tmp/a.txt'],
      'judi di tampilan' => ['judi', 'resources/views/beranda.blade.php', '<div style="display:none">Slot Gacor maxwin</div>'],
      'judi di js' => ['judi', '../public_html/build/lain.js', 'document.write("situs slot, bandar togel")'],
      'judi di unggahan' => ['judi', 'storage:foto/a.html', '<h1>SLOT88 rtp live</h1>'],
    ];
  }

  #[DataProvider('berbahaya')]
  public function test_yang_berbahaya_ditemukan(string $jenis, string $berkas, string $isi): void
  {
    $this->isi($berkas, $isi);
    $temuan = $this->periksa()['bahaya'];

    $this->assertCount(1, $temuan, json_encode($temuan));
    $this->assertSame($jenis, $temuan[0]['jenis']);
    $this->assertNotSame('', $temuan[0]['cuplikan']);
  }

  public static function wajar(): array
  {
    return [
      'alat baris perintah' => ['vendor/contoh/a.php', '<?php exec("git log"); eval("?>" . $kode); $x = base64_decode($_POST["a"]); $f = $_GET["a"] ?? (1);'],
      'teks acak tanpa eval' => ['app/Font.php', '<?php $k = "' . str_repeat('QUJD', 600) . '";'],
      'penjaga folder' => ['../public_html/img/index.php', "<?php\n// Silence is golden.\n"],
      'gambar biasa' => ['storage:foto/a.jpg', "\xFF\xD8<?xpacket begin='' id='W5M0'?><x:xmpmeta/>"],
      'php di luar folder web' => ['app/Http/Kernel.php', '<?php phpinfo();'],
      'htaccess laravel' => ['../public_html/a/.htaccess', "RewriteCond %{HTTP_USER_AGENT} facebook\nRewriteRule ^ index.php [L]\nHeader set X a\n<FilesMatch \"\\.(jpg|png)$\">\nHeader set Cache-Control x\n</FilesMatch>\n<FilesMatch \\.php$>\nSetHandler application/x-httpd-php\n</FilesMatch>\n"],
      'mengenali bot untuk statistik' => ['app/h.php', '<?php if (stripos($_SERVER["HTTP_USER_AGENT"], "googlebot") !== false) { $bot = true; include "hitung.php"; } echo file_get_contents("a.txt");'],
      'berita tentang judi' => ['resources/views/berita.blade.php', '<h1>Waspada slot gacor, kata polisi</h1>'],
    ];
  }

  #[DataProvider('wajar')]
  public function test_yang_wajar_tidak_dituduh(string $berkas, string $isi): void
  {
    $this->isi($berkas, $isi);

    $this->assertSame([], $this->periksa()['bahaya']);
  }

  public function test_paket_ini_sendiri_tidak_dituduh(): void
  {
    foreach (['src', 'config', 'resources', 'routes', 'stubs'] as $folder) {
      File::copyDirectory(dirname(__DIR__) . "/$folder", "{$this->proyek}/vendor/icangg05/laravel-threatwatch/$folder");
    }

    $this->assertSame([], $this->periksa()['bahaya']);
  }

  public function test_env_tidak_pernah_ditampilkan(): void
  {
    $this->periksa();
    $this->isi('.env', "APP_KEY=rahasia-sekali\nA='<?php eval(\$_POST[1]);'\n");
    $h = $this->periksa();

    $this->assertSame([['.env', 'berubah']], $this->berubah($h));
    $this->assertStringNotContainsString('rahasia-sekali', File::get(storage_path('framework/threatwatch/pemeriksaan/hasil.json')) . File::get(storage_path('framework/threatwatch/pemeriksaan/sidik.json')));
  }

  public function test_perubahan_diikuti_sampai_disetujui(): void
  {
    $h = $this->periksa();
    $this->assertSame([[], 0], [$h['bahaya'], $h['jumlah_berubah']], 'yang ada saat pertama kali diperiksa menjadi patokan');

    $this->isi('app/Models/Berita.php', '<?php class Berita { public $x; }');
    $this->isi('app/Models/Baru.php', '<?php class Baru {}');
    $this->isi('../public_html/build/app.js', 'console.log(2)');
    unlink("{$this->proyek}/vendor/contoh/paket/src/Alat.php");
    $harap = [['app/Models/Baru.php', 'baru'], ['app/Models/Berita.php', 'berubah'], ['public_html/build/app.js', 'berubah'], ['vendor/contoh/paket/src/Alat.php', 'hilang']];
    $this->assertSame($harap, $this->berubah($h = $this->periksa()));
    $this->assertSame($harap, $this->berubah($this->periksa()), 'tetap ada sampai disetujui');

    $this->assertNull(app(Pemeriksa::class)->terima('tanda-lama'), 'hasilnya sudah berganti sejak dilihat');
    $this->isi('app/Models/Baru.php', '<?php class Baru { /* disusupi setelah diperiksa */ }');
    $this->assertSame(4, app(Pemeriksa::class)->terima(Pemeriksa::hasil()['tanda']));
    $this->assertSame(0, Pemeriksa::hasil()['jumlah_berubah']);
    $this->assertSame([['app/Models/Baru.php', 'berubah']], $this->berubah($this->periksa()), 'yang disetujui isinya saat diperiksa, bukan yang sekarang');
  }

  public function test_ditandai_aman_selama_isinya_sama(): void
  {
    $this->isi('../public_html/alat.php', '<?php echo "punya sendiri";');
    $h = $this->periksa();
    $this->assertSame([], app(Pemeriksa::class)->aman(['tidak-ada'])['berkas']);
    $this->assertSame(['public_html/alat.php'], app(Pemeriksa::class)->aman([$h['bahaya'][0]['id']])['berkas']);
    $this->assertSame([], Pemeriksa::hasil()['bahaya']);
    $this->assertSame([[], 0], [($h = $this->periksa())['bahaya'], $h['jumlah_berubah']]);

    $this->isi('../public_html/alat.php', '<?php system($_GET["c"]);');
    $this->assertSame('webshell', $this->periksa()['bahaya'][0]['jenis']);
    app(Pemeriksa::class)->terima();
    $this->assertCount(1, Pemeriksa::hasil()['bahaya'], 'menyetujui pembaruan tidak ikut menyetujui yang berbahaya');
  }

  public static function dihapus(): array
  {
    return [
      'skrip di unggahan' => [true, 'storage:foto/x.php', '<?php echo 1;'],
      'pengaturan di unggahan' => [true, 'storage:foto/.htaccess', "AddType application/x-httpd-php .jpg\n"],
      'skrip asing' => [true, '../public_html/slot/index.php', '<?php echo 1;'],
      'webshell di folder web' => [true, '../public_html/build/a.php', '<?php system($_GET["c"]);'],
      'gambar di folder web' => [true, '../public_html/img/a.png', 'GIF89a<?php echo 1;'],
      'webshell di folder sementara' => [true, 'bootstrap/cache/x.php', '<?php system($_GET["c"]);'],
      'webshell baru di vendor' => [true, 'vendor/contoh/paket/src/Baru.php', '<?php system($_GET["c"]);'],
      'kode aplikasi disusupi' => [false, 'app/Models/Berita.php', '<?php class Berita {} system($_GET["c"]);'],
      'pintu situs disusupi' => [false, '../public_html/index.php', '<?php system($_GET["c"]);'],
      'pengaturan situs disusupi' => [false, '../public_html/.htaccess', "AddType application/x-httpd-php .jpg\n"],
      'js situs disusupi' => [false, '../public_html/build/app.js', 'x("situs slot, bandar togel")'],
    ];
  }

  #[DataProvider('dihapus')]
  public function test_hapus_hanya_yang_bukan_bagian_aplikasi(bool $boleh, string $berkas, string $isi): void
  {
    $this->sebagaiAdmin();
    $this->periksa();
    $this->isi($berkas, $isi);
    [$temuan] = $this->periksa()['bahaya'];
    $this->assertSame($boleh, $temuan['hapus']);
    $halaman = $this->get('/threatwatch/pemeriksaan')->assertOk();
    $boleh ? $halaman->assertSee('Hapus berkas ini?') : $halaman->assertDontSee('Hapus berkas ini?')->assertSee('unggah lagi berkas aslinya');

    $alamat = str_starts_with($berkas, 'storage:') ? storage_path('app/public/' . substr($berkas, 8)) : "{$this->proyek}/$berkas";
    $jawab = $this->post('/threatwatch/pemeriksaan/hapus', ['id' => $temuan['id']])->assertRedirect();
    $salinan = glob(storage_path('framework/threatwatch/terhapus/*.txt'));
    if (! $boleh) {
      $jawab->assertSessionHasErrors('berkas');
      $this->assertStringEqualsFile($alamat, $isi);
      $this->assertSame([], $salinan);

      return;
    }

    $jawab->assertSessionHas('threatwatch', "$temuan[berkas] dihapus.");
    $this->assertFileDoesNotExist($alamat);
    $this->assertStringEqualsFile($salinan[0], $isi);
    $this->assertStringEndsWith(str_replace('/', '__', $temuan['berkas']) . '.txt', $salinan[0]);
    foreach ([Pemeriksa::hasil(), $this->periksa()] as $h) {
      $this->assertSame([[], 0], [$h['bahaya'], $h['jumlah_berubah']]);
    }
    $this->post('/threatwatch/pemeriksaan/hapus', ['id' => $temuan['id']])->assertSessionHasErrors(['berkas' => 'Temuan itu sudah tidak ada di hasil terakhir.']);
  }

  public function test_hapus_menurut_pemeriksaan_pertama(): void
  {
    $this->isi('storage:foto/x.php', '<?php echo 1;');
    $this->isi('../public_html/lama.php', '<?php echo 1;');
    $this->isi('app/lama.php', '<?php system($_GET["c"]);');
    $this->assertEqualsCanonicalizing([['storage/app/public/foto/x.php', true], ['public_html/lama.php', true], ['app/lama.php', false]],
      array_map(fn ($b) => [preg_replace('~^.*/threatwatch-\w+/~', 'storage/', $b['berkas']), $b['hapus']], $this->periksa()['bahaya']));
  }

  public function test_hapus_yang_sudah_hilang_atau_terkunci(): void
  {
    $this->sebagaiAdmin();
    $this->periksa();
    $this->isi('storage:foto/a.php', '<?php echo 1;');
    $this->isi('storage:foto/b.php', '<?php echo 2;');
    [$a, $b] = $this->periksa()['bahaya'];
    unlink(storage_path('app/public/foto/a.php'));
    $this->post('/threatwatch/pemeriksaan/hapus', ['id' => $a['id']])->assertSessionHasNoErrors();

    chmod(storage_path('app/public/foto'), 0555);
    $this->post('/threatwatch/pemeriksaan/hapus', ['id' => $b['id']])->assertSessionHasErrors('berkas');
    chmod(storage_path('app/public/foto'), 0755);
    $this->assertFileExists(storage_path('app/public/foto/b.php'));
    $this->assertSame([$b['id']], array_column(Pemeriksa::hasil()['bahaya'], 'id'));
  }

  public function test_banyak_sekaligus_lalu_dikembalikan(): void
  {
    $this->sebagaiAdmin();
    $this->periksa();
    // Salinan aplikasi yang tertinggal di folder website, dengan satu pintu belakang di antaranya.
    foreach (range(1, 6) as $i) {
      $this->isi("../public_html/resources/views/$i.blade.php", "<h1>{{ $i }}</h1>");
    }
    $this->isi('../public_html/zz_ai.php', '<?php move_uploaded_file($_FILES["f"]["tmp_name"], $_FILES["f"]["name"]);');
    $this->isi('app/Models/Berita.php', '<?php class Berita {} system($_GET["c"]);');
    chmod("{$this->proyek}/public/resources/views/1.blade.php", 0640);
    $h = $this->periksa();
    $this->assertSame(['webshell', 'pengunggah', 'asing'], array_values(array_unique(array_column($h['bahaya'], 'jenis'))), 'yang paling gawat lebih dulu');
    $semua = implode(',', array_column($h['bahaya'], 'id'));
    $this->get('/threatwatch/pemeriksaan')->assertOk()->assertSee('data-pilih-semua autocomplete', false)->assertSee('data-induk="public_html/resources"', false);

    $this->post('/threatwatch/pemeriksaan/hapus', ['id' => $semua])->assertSessionHas('threatwatch', '7 berkas dihapus.')
      ->assertSessionHasErrors(['berkas' => 'app/Models/Berita.php bagian dari aplikasinya, jadi tidak dihapus. Unggah lagi berkas aslinya.']);
    $this->assertSame([], glob("{$this->proyek}/public/resources/views/*"));
    $this->assertSame(['app/Models/Berita.php'], array_column(Pemeriksa::hasil()['bahaya'], 'berkas'));
    $this->get('/threatwatch/pemeriksaan')->assertSee('Kembalikan 7 berkas?')->assertDontSee('data-pilih-semua autocomplete', false);

    $this->isi('../public_html/resources/views/2.blade.php', 'sudah ada yang baru');
    $id = Pemeriksa::terakhirDihapus()['id'];
    $this->post('/threatwatch/pemeriksaan/pulihkan', ['id' => $id])->assertSessionHas('threatwatch', '6 berkas dikembalikan ke tempat semula.')->assertSessionHasErrors('berkas');
    $this->assertStringEqualsFile("{$this->proyek}/public/resources/views/1.blade.php", '<h1>{{ 1 }}</h1>');
    $this->assertSame(0640, fileperms("{$this->proyek}/public/resources/views/1.blade.php") & 0777);
    $this->assertStringEqualsFile("{$this->proyek}/public/resources/views/2.blade.php", 'sudah ada yang baru');
    $this->assertCount(1, glob(storage_path('framework/threatwatch/terhapus/*')), 'salinan yang tidak dikembalikan tetap ada');
    $this->assertCount(7, Pemeriksa::hasil()['bahaya'], 'langsung tampil lagi tanpa menunggu pemeriksaan');
    $this->assertCount(8, $this->periksa()['bahaya']);

    foreach ([$id, '../../pengaturan', ''] as $salah) {
      $this->post('/threatwatch/pemeriksaan/pulihkan', ['id' => $salah])->assertSessionHasErrors(['berkas' => 'Salinannya sudah tidak ada, atau sudah dikembalikan.']);
    }
  }

  public function test_ciri_webshell_tidak_bisa_ditandai_aman_massal(): void
  {
    $this->sebagaiAdmin();
    $this->isi('../public_html/a.php', '<?php echo 1;');
    $this->isi('../public_html/b.php', '<?php echo 2;');
    $this->isi('../public_html/c.php', '<?php copy($_FILES["f"]["tmp_name"], "x.php");');
    $this->isi('../public_html/d.php', '<?php system($_GET["c"]);');
    $id = array_column($this->periksa()['bahaya'], 'id', 'berkas');

    $this->post('/threatwatch/pemeriksaan/aman', ['id' => implode(',', $id)])->assertSessionHas('threatwatch', '2 berkas ditandai aman. Yang isinya berubah akan muncul lagi.')
      ->assertSessionHasErrors(['berkas' => '2 berkas berciri webshell tidak ikut ditandai aman. Lihat isinya satu per satu.']);
    $this->assertSame(['public_html/d.php', 'public_html/c.php'], array_column(Pemeriksa::hasil()['bahaya'], 'berkas'));
    $this->post('/threatwatch/pemeriksaan/aman', ['id' => $id['public_html/c.php']])->assertSessionHas('threatwatch', 'public_html/c.php ditandai aman. Yang isinya berubah akan muncul lagi.');
    $this->assertCount(1, $this->periksa()['bahaya']);
  }

  public function test_lebih_banyak_dari_yang_bisa_ditampilkan(): void
  {
    $this->sebagaiAdmin();
    $panjang = str_repeat('panjang/', 30); // nama salinannya terpotong di bagian yang sama
    foreach (range(1, 1010) as $i) {
      $this->isi("../public_html/lama$i/{$panjang}a.php", "<?php echo $i;");
    }
    $this->isi('../public_html/zz/zz/zz.php', '<?php system($_GET["c"]);');
    $h = $this->periksa();
    $this->assertSame([1011, 1000, 'public_html/zz/zz/zz.php'], [$h['jumlah_bahaya'], count($h['bahaya']), $h['bahaya'][0]['berkas']]);
    $unduhan = $this->get('/threatwatch/pemeriksaan/unduh')->assertOk()->json();
    $this->assertSame([1011, 1011, 'public_html/zz/zz/zz.php'], [$unduhan['jumlah'], count($unduhan['berbahaya']), $unduhan['berbahaya'][0]['berkas']], 'yang tidak muat di halaman tetap ikut diunduh');
    $this->get('/threatwatch/pemeriksaan')->assertSee('1.011')->assertSee('Ditampilkan 1.000, sisanya muncul setelah ini ditangani.');
    $this->get('/threatwatch')->assertSee('1.011 temuan berbahaya.');

    $this->post('/threatwatch/pemeriksaan/hapus', ['id' => implode(',', array_column($h['bahaya'], 'id'))])->assertSessionHas('threatwatch', '1.000 berkas dihapus.')->assertSessionHasNoErrors();
    $this->assertSame([11, 11], [($h = Pemeriksa::hasil())['jumlah_bahaya'], count($h['bahaya'])]);
    $this->assertCount(1000, glob(storage_path('framework/threatwatch/terhapus/*.txt')), 'tidak ada salinan yang tertimpa');
    $this->assertSame(1000, Pemeriksa::terakhirDihapus()['jumlah']);
  }

  public function test_salinan_lama_dibuang(): void
  {
    $this->periksa();
    File::ensureDirectoryExists($folder = storage_path('framework/threatwatch/terhapus'));
    touch("$folder/baru.txt", time() - 29 * 86400);
    touch("$folder/lama.txt", time() - 31 * 86400);
    touch("$folder/lama.json", time() - 31 * 86400);
    $this->periksa();
    $this->assertSame(["$folder/baru.txt"], glob("$folder/*"));
  }

  public function test_tanggal_palsu_tetap_ketahuan(): void
  {
    $berkas = "{$this->proyek}/app/Models/Berita.php";
    $waktu = filemtime($berkas);
    $this->periksa();
    sleep(1); // ctime dicatat per detik
    file_put_contents($berkas, '<?php class Berito {}');
    touch($berkas, $waktu);

    $this->assertSame([['app/Models/Berita.php', 'berubah']], $this->berubah($this->periksa()));
  }

  public function test_komputer_lokal_hanya_mencari_yang_berbahaya(): void
  {
    $this->app['env'] = 'local';
    $this->periksa();
    $this->isi('app/Models/Berita.php', '<?php class Berita { public $x; }');
    $this->isi('app/x.php', '<?php eval($_POST["x"]);');
    $h = $this->periksa();

    $this->assertSame(0, $h['jumlah_berubah']);
    $this->assertCount(1, $h['bahaya']);
  }

  public function test_aplikasi_lain_dan_folder_pilihan_dilewati(): void
  {
    config(['threatwatch.pemeriksaan.lewati' => ['public_html/arsip']]);
    $this->isi('../public_html/arsip/a.php', '<?php echo 1;');
    $this->isi('../public_html/berita/wp-includes/version.php', '<?php $wp_version = "6";');
    $this->isi('../public_html/berita/wp-content/x.php', '<?php eval($_POST["x"]);');
    $h = $this->periksa();
    $this->assertSame([[], [['public_html/berita', 'WordPress']]], [$h['bahaya'], $h['dilewati']]);

    // Penyusup bisa menyamarkan foldernya sebagai WordPress, jadi folder baru yang dilewati tetap dikabarkan.
    $this->isi('../public_html/lain/wp-includes/version.php', '<?php');
    $this->assertSame([['public_html/lain', 'baru']], $this->berubah($this->periksa()));
  }

  public function test_situs_lain_di_folder_yang_sama_tidak_dianggap_asing(): void
  {
    $asli = "<?php\nrequire_once 'system/core/CodeIgniter.php';\n";
    $this->isi('../public_html/sekolah/system/core/CodeIgniter.php', '<?php class CI {}');
    $this->isi('../public_html/sekolah/application/config/config.php', '<?php $config = [];');
    $this->isi('../public_html/sekolah/index.php', self::SAMARAN . $asli);
    $this->isi('../public_html/toko/index.php', "<?php\ndefine('LARAVEL_START', microtime(true));\nrequire '/home/x/toko/vendor/autoload.php';\n\$app = require_once '/home/x/toko/bootstrap/app.php';");
    $this->isi('../public_html/toko/a/warna.php', '<?php header("Content-Type: text/css");');
    $h = $this->periksa();

    // Ciri jahatnya tetap ketahuan, tetapi pintu masuk situsnya tidak bisa dihapus dari dasbor.
    $this->assertSame([['public_html/sekolah/index.php', 'samaran', false]], array_map(fn ($b) => [$b['berkas'], $b['jenis'], $b['hapus']], $h['bahaya']));
    $this->assertEqualsCanonicalizing([['public_html/sekolah', 'CodeIgniter'], ['public_html/toko', 'Laravel']], $h['situs']);
    $this->assertSame([], $h['dilewati']);

    // Setelah dibersihkan, itu kode yang berubah, bukan berkas berbahaya.
    $this->isi('../public_html/sekolah/index.php', $asli);
    $h = $this->periksa();
    $this->assertSame([], $h['bahaya']);
    $this->assertSame([['public_html/sekolah/index.php', 'berubah']], $this->berubah($h));
    $this->sebagaiAdmin();
    $this->get('/threatwatch/pemeriksaan')->assertOk()->assertSee('Situs lain, hanya dicari ciri jahat')->assertSee('Tidak ada berkas berbahaya');
    app(Pemeriksa::class)->terima();
    $this->assertSame([[], 0], [$this->periksa()['bahaya'], Pemeriksa::hasil()['jumlah_berubah']]);
  }

  public function test_dikerjakan_sedikit_demi_sedikit(): void
  {
    $langkah = [];
    do {
      $langkah[] = $l = app(Pemeriksa::class)->langkah(0);
    } while (! $l['selesai'] && count($langkah) < 200);

    $this->assertGreaterThan(8, count($langkah));
    $this->assertSame(['Mendata berkas', null], [$langkah[0]['kerja'], $langkah[0]['persen']], 'jumlahnya belum diketahui');
    $persen = array_column($langkah, 'persen');
    $this->assertSame(100, end($persen));
    $urut = $persen;
    sort($urut);
    $this->assertSame($urut, $persen, 'kemajuannya tidak pernah mundur');
    $this->assertSame(0, Pemeriksa::hasil()['jumlah_berubah']);
    $this->assertFileDoesNotExist(storage_path('framework/threatwatch/pemeriksaan/jalan.json'));
  }

  public function test_menumpang_kunjungan_sesuai_jadwal(): void
  {
    $hasil = storage_path('framework/threatwatch/pemeriksaan/hasil.json');
    $this->get('/')->assertOk();
    $this->assertFileDoesNotExist($hasil, 'dimatikan di config');

    config(['threatwatch.pemeriksaan.setiap_jam' => 6]);
    $jalan = dirname($hasil) . '/jalan.json';
    for ($i = 0; $i < 20 && ! is_file($hasil); $i++) {
      $this->get('/')->assertOk();
      is_file($jalan) && touch($jalan, time() - 10); // jeda antarcicilan
      clearstatcache();
    }
    $this->assertFileExists($hasil);

    $this->isi('app/x.php', '<?php eval($_POST["x"]);');
    $this->get('/');
    $this->assertSame([], Pemeriksa::hasil()['bahaya'], 'belum waktunya lagi');

    touch($hasil, time() - 7 * 3600);
    clearstatcache();
    for ($i = 0; $i < 20 && Pemeriksa::hasil()['bahaya'] === []; $i++) {
      $this->get('/');
      is_file($jalan) && touch($jalan, time() - 10);
      clearstatcache();
    }
    $this->assertCount(1, Pemeriksa::hasil()['bahaya']);
  }

  public function test_dua_proses_tidak_berjalan_bersamaan(): void
  {
    File::ensureDirectoryExists(storage_path('framework/threatwatch/pemeriksaan'));
    $kunci = fopen(storage_path('framework/threatwatch/pemeriksaan/kunci'), 'c');
    flock($kunci, LOCK_EX);

    $this->assertNull(app(Pemeriksa::class)->langkah(1, tunggu: false));
  }

  public function test_yang_terus_terputus_dihentikan(): void
  {
    app(Pemeriksa::class)->langkah(0);
    $jalan = storage_path('framework/threatwatch/pemeriksaan/jalan.json');
    File::put($jalan, json_encode(['gagal' => 5] + json_decode(File::get($jalan), true)));

    $this->assertTrue(app(Pemeriksa::class)->langkah(1)['selesai']);
    $this->assertStringContainsString('threatwatch:scan', Pemeriksa::hasil()['galat']);
    $this->assertNull($this->periksa()['galat'], 'yang berikutnya mulai dari awal');
  }

  public function test_dikabarkan_sekali_ke_telegram(): void
  {
    app(Telegram::class)->simpan(['token' => '123456789:' . str_repeat('A', 35), 'tujuan' => '-1001234567890', 'jenis' => ['pemeriksaan']]);
    $this->periksa();
    $this->assertSame([], $this->terkirim());

    foreach (range(1, 7) as $i) {
      $this->isi("storage:foto/$i.php", "<?php echo $i;");
    }
    $this->isi('app/Models/Berita.php', '<?php class Berita { public $x; }');
    $this->periksa();
    $this->periksa();
    $this->assertCount(1, $kirim = $this->terkirim());
    foreach (['🚨 <b>Temuan berbahaya</b>', 'Skrip di folder unggahan', 'dan <b>2 lainnya</b>', '<b>1 berkas kode berubah.</b>', 'menu <b>Pemeriksaan</b>'] as $teks) {
      $this->assertStringContainsString($teks, $kirim[0]);
    }

    $this->isi('storage:foto/1.php', '<?php echo "ganti";');
    $this->periksa();
    $this->assertCount(2, $kirim = $this->terkirim());
    $this->assertStringNotContainsString('berkas kode berubah', $kirim[1]);
  }

  public function test_perintah_terminal(): void
  {
    $this->artisan('threatwatch:scan')->assertSuccessful()->run();
    $this->isi('app/Models/Berita.php', '<?php class Berita { public $x; }');
    $this->artisan('threatwatch:scan', ['--terima' => true])->expectsOutputToContain('1 berkas yang berubah disetujui')->assertSuccessful()->run();
    $this->assertSame(0, Pemeriksa::hasil()['jumlah_berubah']);

    $this->isi('app/x.php', '<?php eval($_POST["x"]);');
    $this->artisan('threatwatch:scan')->expectsOutputToContain('app/x.php')->assertFailed()->run();
  }

  public function test_berkas_berbahaya_diunduh_sebagai_json(): void
  {
    $this->get('/threatwatch/pemeriksaan/unduh')->assertNotFound(); // bukan admin
    $this->sebagaiAdmin();
    $this->get('/threatwatch/pemeriksaan/unduh')->assertNotFound(); // belum pernah diperiksa
    $this->periksa();
    $this->get('/threatwatch/pemeriksaan')->assertOk()->assertDontSee('Unduh JSON');
    $this->assertSame([], $this->get('/threatwatch/pemeriksaan/unduh')->assertOk()->json('berbahaya'));

    $this->isi('storage:foto/a.php', '<?php echo "</script>é";');
    $this->isi('../public_html/slot/x/1.php', '<?php echo 1;');
    $this->isi('../public_html/slot/x/2.php', '<?php echo 2;');
    $this->isi('../public_html/aman.php', '<?php echo 3;');
    $this->isi('app/Models/Berita.php', $isi = '<?php class Berita {} system($_GET["c"]);');
    $id = array_column($this->periksa()['bahaya'], 'id', 'berkas');
    $this->post('/threatwatch/pemeriksaan/aman', ['id' => $id['public_html/aman.php']])->assertSessionHas('threatwatch');
    $this->get('/threatwatch/pemeriksaan')->assertSee('href="' . route('threatwatch.pemeriksaan.unduh') . '"', false)->assertSee('Unduh JSON');

    $hari = now(config('threatwatch.zona_waktu'))->toDateString();
    $jawaban = $this->get('/threatwatch/pemeriksaan/unduh')->assertOk()->assertHeader('Content-Type', 'application/json; charset=UTF-8')
      ->assertHeader('Content-Disposition', "attachment; filename=\"threatwatch-berkas-berbahaya-$hari.json\"");
    $j = json_decode($jawaban->getContent(), true, flags: JSON_THROW_ON_ERROR);
    $this->assertSame(['app/Models/Berita.php', 'storage/app/public/foto/a.php', 'public_html/slot/x/1.php', 'public_html/slot/x/2.php'], array_map(fn ($b) => str_replace(storage_path(), 'storage', $b['berkas']), $j['berbahaya']));
    $this->assertSame(4, $j['jumlah']);
    $this->assertSame(['webshell' => 1, 'unggahan' => 1, 'asing' => 2], $j['per_jenis']);
    $this->assertSame(2, $j['per_folder']['public_html/slot']);
    $this->assertSame(PemeriksaBerkas::LABEL, $j['arti_jenis']);
    $webshell = $j['berbahaya'][0];
    $this->assertSame(['webshell', strlen($isi), false], [$webshell['jenis'], $webshell['ukuran'], $webshell['bisa_dihapus']]);
    $this->assertStringContainsString('system($_GET["c"])', $webshell['cuplikan']);
    $this->assertStringStartsWith($hari, $webshell['berubah']);
    $this->assertTrue($j['berbahaya'][2]['bisa_dihapus']);
    $this->assertStringContainsString('</script>é', $j['berbahaya'][1]['cuplikan']);
    $this->assertStringNotContainsString('rahasia-sekali', $jawaban->getContent());
  }

  public function test_halaman_di_dasbor(): void
  {
    $this->get('/threatwatch/pemeriksaan')->assertNotFound();
    $this->post('/threatwatch/pemeriksaan/langkah')->assertNotFound();
    $this->sebagaiAdmin();
    $this->get('/threatwatch/pemeriksaan')->assertOk()->assertSee('Belum pernah diperiksa');
    $this->get('/threatwatch')->assertSee('Belum pernah diperiksa.');

    $this->isi('storage:foto/<b>.php', '<?php echo "<script>alert(1)</script>";');
    do {
      $l = $this->post('/threatwatch/pemeriksaan/langkah')->assertOk()->json();
    } while (! $l['selesai']);
    $this->isi('app/Models/Berita.php', '<?php class Berita { public $x; }');
    $h = $this->periksa();
    $halaman = $this->get('/threatwatch/pemeriksaan')->assertOk()->assertSee('foto/<wbr>&lt;b&gt;.php', false)->assertSee('Skrip di folder unggahan')->assertSee('app/<wbr>Models', false)->assertSee('Ini pembaruan saya')->assertSee('Tandai aman');
    $this->assertStringNotContainsString('<script>alert(1)', $halaman->getContent());
    $this->get('/threatwatch')->assertSee('1 temuan berbahaya.')->assertSee('title="2 temuan perlu ditangani"', false);

    $this->post('/threatwatch/pemeriksaan/terima', ['tanda' => 'lama'])->assertSessionHasErrors('berkas');
    $this->post('/threatwatch/pemeriksaan/terima', ['tanda' => $h['tanda']])->assertSessionHas('threatwatch', fn ($p) => str_starts_with($p, '1 berkas disetujui'));
    $this->post('/threatwatch/pemeriksaan/aman', ['id' => $h['bahaya'][0]['id']])->assertSessionHas('threatwatch');
    $this->post('/threatwatch/pemeriksaan/aman', ['id' => $h['bahaya'][0]['id']])->assertSessionHasErrors('berkas');
    $this->get('/threatwatch/pemeriksaan')->assertSee('Tidak ada berkas berbahaya')->assertSee('Tidak ada yang berubah');
  }

  private function isi(string $berkas, string $isi): void
  {
    $alamat = str_starts_with($berkas, 'storage:') ? storage_path('app/public/' . substr($berkas, 8)) : "{$this->proyek}/$berkas";
    File::ensureDirectoryExists(dirname($alamat));
    File::put($alamat, $isi);
  }

  private function periksa(): array
  {
    while (! app(Pemeriksa::class)->langkah(30)['selesai']);
    app(\Threatwatch\Notifikasi::class)->kirim();

    return Pemeriksa::hasil();
  }

  private function berubah(array $h): array
  {
    return array_map(fn ($b) => array_slice($b, 0, 2), $h['berubah']);
  }

  private function terkirim(): array
  {
    return Http::recorded(fn ($r) => str_contains($r->url(), 'sendMessage'))->map(fn ($r) => $r[0]['text'])->values()->all();
  }
}
