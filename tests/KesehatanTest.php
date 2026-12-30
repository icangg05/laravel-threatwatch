<?php

namespace Threatwatch\Tests;

use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request as Permintaan;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;
use PHPUnit\Framework\Attributes\DataProvider;
use Threatwatch\Htaccess;
use Threatwatch\Models\Kunjungan;
use Threatwatch\PaketRentan;
use Threatwatch\Pemeriksa;
use Threatwatch\PemeriksaKesehatan;
use Threatwatch\Pengaturan;
use Threatwatch\Telegram;
use Threatwatch\Threatwatch;

class KesehatanTest extends TestCase
{
  private const STUB = __DIR__ . '/../stubs/htaccess.txt';

  private const GUZZLE = '>=8.0.0,<8.8.1|>=7.0.0,<7.19.1';

  /** Yang dikirim Apache langsung, tanpa Laravel: alamat => isi. */
  private array $berkas = [];

  private bool $terkunci = true;

  /** Penolakan Apache diteruskan halaman galat hosting ke Laravel. */
  private bool $dialihkan = false;

  /** Alamatnya dijawab pemeriksaan bot di depan server web. */
  private bool $tantangan = false;

  private bool $putus = false;

  /** Galat sesaat: alamat => status berikutnya, dipakai satu per satu; 0 = seluruh situsnya berhenti menjawab. */
  private array $galat = [];

  private string $google = '<h1>Beranda</h1>';

  private string $biasa = '<h1>Beranda</h1>';

  private array $celah = [];

  private string $dasar;

  protected function setUp(): void
  {
    parent::setUp();
    $this->withoutMiddleware([ValidateCsrfToken::class]);
    Sleep::fake();
    $this->dasar = sys_get_temp_dir() . '/tw-sehat-' . bin2hex(random_bytes(4));
    File::makeDirectory("{$this->dasar}/public", recursive: true);
    File::put("{$this->dasar}/public/index.php", '<?php');
    File::put("{$this->dasar}/public/.htaccess", trim(File::get(self::STUB)) . "\n");
    $this->app->setBasePath($this->dasar);
    $this->app->usePublicPath("{$this->dasar}/public");

    Http::fake(function (Permintaan $kirim) {
      if ($this->putus) {
        throw new ConnectionException('putus');
      }
      $alamat = (string) parse_url($kirim->url(), PHP_URL_PATH);
      $kunci = str_starts_with($alamat, '/storage/uji-') ? 'uji' : $alamat;
      if ($this->galat[$kunci] ?? []) {
        $status = array_shift($this->galat[$kunci]);
        $this->putus = $status === 0;

        return $this->putus ? throw new ConnectionException('putus') : Http::response('galat', $status);
      }

      return match (parse_url($kirim->url(), PHP_URL_HOST)) {
        'packagist.org' => Http::response(['advisories' => $this->celah]),
        'github.com' => Http::response("001e# service=git-upload-pack\n0000" . implode("\n", array_map(fn ($sha, $tag) => '003e' . str_repeat($sha, 40) . " refs/tags/$tag", ['a', 'b', 'c', 'd', 'e'], ['v1.9.0', 'v1.10.2', 'v1.10.2^{}', 'v2.0.0-uji', 'v1.4.0'])) . "\n0000"),
        'api.telegram.org' => Http::response(['ok' => true, 'result' => ['chat' => ['title' => 'Kanal Uji']]]),
        default => match (true) {
          isset($this->berkas[$alamat]) => Http::response($this->berkas[$alamat]),
          $this->terkunci && str_starts_with($alamat, '/storage/uji-') => Http::response('ditolak', 403),
          $this->tantangan && str_starts_with($alamat, '/storage/uji-') => Http::response('<title>Just a moment...</title>', 403, ['cf-mitigated' => 'challenge']),
          $alamat === '/' || $alamat === '' => Http::response(str_contains($kirim->header('User-Agent')[0], 'Googlebot') ? $this->google : $this->biasa),
          default => $this->laravel($kirim),
        },
      };
    });
  }

  protected function tearDown(): void
  {
    File::deleteDirectory($this->dasar);
    parent::tearDown();
  }

  public static function rentang(): array
  {
    return [
      [true, '8.8.0', self::GUZZLE], [false, '8.8.1', self::GUZZLE], [true, '7.19.0', self::GUZZLE], [false, '7.19.1', self::GUZZLE], [false, '6.5.8', self::GUZZLE],
      [true, '8.1.14', '>=8.0.0,<8.1.0|>=8.1.0,<8.1.15'], [false, '8.1.15', '>=8.0.0,<8.1.0|>=8.1.0,<8.1.15'],
      [true, '1.2', '<=1.2.0'], [false, '1.2.1', '<=1.2.0'], [true, '3.0.1', '=3.0.1'], [true, '3.0.1', '3.0.1'], [false, '3.0.2', '3.0.1'],
      [true, '1.0.0', '*'], [true, '2.5.0', '>= 2.0, < 3.0 || >=4'], [true, '2.0.0-beta1', '<2.0.0'], [true, '1.5', 'v1.5.0'], [false, '1.5', 'dev-main'], [false, '1.5', '>1.0,!=1.5.0'],
    ];
  }

  #[DataProvider('rentang')]
  public function test_rentang_versi(bool $harap, string $versi, string $rentang): void
  {
    $this->assertSame($harap, PaketRentan::kena($versi, $rentang));
  }

  public function test_paket_bercelah_dan_versi_amannya(): void
  {
    $this->celah = [
      'contoh/a' => [
        ['advisoryId' => 'A1', 'affectedVersions' => '>=8.0.0,<8.1.0|>=8.1.0,<8.1.15', 'severity' => 'medium', 'title' => 'Satu', 'link' => 'https://contoh.test/1'],
        ['advisoryId' => 'A2', 'cve' => 'CVE-1', 'affectedVersions' => '<8.0.9', 'severity' => 'high', 'title' => 'Dua', 'link' => 'javascript:alert(1)'],
        ['advisoryId' => 'A3', 'affectedVersions' => '>=9.0,<9.2', 'severity' => 'critical', 'title' => 'Bukan versi ini'],
      ],
      'contoh/b' => [['advisoryId' => 'B1', 'affectedVersions' => '>=1.0', 'severity' => null, 'title' => 'Belum diperbaiki', 'link' => null]],
      'contoh/c' => [['advisoryId' => 'C1', 'affectedVersions' => '<2.0', 'severity' => 'low', 'title' => 'Sudah aman']],
      'tidak/terpasang' => [['advisoryId' => 'D1', 'affectedVersions' => '*', 'severity' => 'high']],
    ];
    $hasil = PaketRentan::periksa(['contoh/a' => '8.0.2', 'contoh/b' => '1.4.0', 'contoh/c' => '2.0.0']);

    $this->assertSame(3, $hasil['diperiksa']);
    $this->assertSame(['contoh/a', 'contoh/b'], array_column($hasil['paket'], 'nama'));
    $this->assertSame(['8.1.15', null], array_column($hasil['paket'], 'aman'), 'bukan 8.1.0, karena versi itu juga kena');
    $this->celah = ['contoh/a' => [['affectedVersions' => '>=2.0.0,<=3.15.1'], ['affectedVersions' => '<3.17.0']], 'contoh/b' => [['affectedVersions' => '>=2.0.0,<=3.15.1']]];
    $this->assertSame(['3.17.0', 'di atas 3.15.1'], array_column(PaketRentan::periksa(['contoh/a' => '3.15.1', 'contoh/b' => '3.15.1'])['paket'], 'aman'));
    $this->assertSame([3, 0], array_column($hasil['paket'], 'tingkat'));
    $this->assertSame([['CVE-1', null], ['A1', 'https://contoh.test/1']], array_map(fn ($c) => [$c['id'], $c['tautan']], $hasil['paket'][0]['celah']));
  }

  public function test_versi_aman_yang_beda_versi_besar(): void
  {
    // Seperti laravel/framework: versi 8 sampai 11 tidak diperbaiki lagi, celahnya baru ditutup di 12 dan 13.
    $this->celah = ['laravel/framework' => [['affectedVersions' => '<12.77.0|>=13.0.0,<13.46.0']]];
    foreach (['8.83.29' => ['12.77.0', true], '12.47.0' => ['12.77.0', false], '13.0.0' => ['13.46.0', false]] as $versi => [$aman, $besar]) {
      $this->assertSame($aman, PaketRentan::periksa(['laravel/framework' => $versi])['paket'][0]['aman']);
      $this->assertSame($besar, PaketRentan::versiBesar($versi, $aman), $versi);
    }
    $this->assertFalse(PaketRentan::versiBesar('4.0.4', 'di atas 4.0.5'));
    $this->assertTrue(PaketRentan::versiBesar('3.9.0', 'di atas 4.0.5'));
    $this->assertFalse(PaketRentan::versiBesar('3.9.0', null), 'belum ada perbaikannya');
  }

  public function test_hanya_paket_packagist_yang_ditanyakan(): void
  {
    File::put($berkas = "{$this->dasar}/installed.json", json_encode(['dev-package-names' => ['contoh/uji'], 'packages' => [
      ['name' => 'contoh/a', 'version' => 'v1.2.3', 'notification-url' => 'https://packagist.org/downloads/'],
      ['name' => 'contoh/uji', 'version' => '1.0.0', 'notification-url' => 'https://packagist.org/downloads/'],
      ['name' => 'kantor/rahasia', 'version' => '1.0.0'],
      ['name' => 'contoh/cabang', 'version' => 'dev-main', 'notification-url' => 'https://packagist.org/downloads/'],
    ]]));

    $this->assertSame(['contoh/a' => '1.2.3'], PaketRentan::terpasang($berkas));
    $this->assertSame([], PaketRentan::terpasang("{$this->dasar}/tidak-ada.json"));
    $this->assertArrayHasKey('laravel/framework', PaketRentan::terpasang());
  }

  public function test_situs_yang_baik(): void
  {
    $k = $this->periksa();

    $this->assertSame(['baik', 'baik', 'baik', 'baik'], [$k['paket']['keadaan'], $k['rahasia']['keadaan'], $k['unggahan']['keadaan'], $k['debug']['keadaan']]);
    $this->assertStringContainsString('1.10.2', $k['rilis']['isi'], 'versi 1.10 lebih baru daripada 1.9');
    $this->assertSame(['versi' => '1.10.2', 'commit' => str_repeat('c', 40)], PemeriksaKesehatan::rilis(), 'commit dari tag yang diberi catatan');
    $this->assertSame([], Pemeriksa::hasil()['bahaya']);
    $this->assertSame(0, Kunjungan::count(), 'membuka situsnya sendiri tidak tercatat sebagai serangan');
  }

  public function test_berkas_rahasia_yang_terbuka(): void
  {
    $this->berkas = ['/.env' => "# catatan\nAPP_NAME=Contoh\nAPP_KEY=x\n", '/.git/HEAD' => '<!DOCTYPE html><h1>Tidak ada</h1>', '/storage/logs/laravel.log' => "[2026-12-27 10:00:00] production.ERROR: x\n"];
    $k = $this->periksa()['rahasia'];

    $this->assertSame('buruk', $k['keadaan']);
    $this->assertStringStartsWith('/.env, /storage/logs/laravel.log bisa dibuka', $k['isi']);
    $this->assertSame(1, Pemeriksa::jumlah());
  }

  public function test_folder_unggahan_dikunci_dari_dasbor(): void
  {
    $lama = preg_replace('~\n    # Kunci folder unggahan.*?\[F,NC\]\n~s', '', trim(File::get(self::STUB)));
    File::put("{$this->dasar}/public/.htaccess", "$lama\n\n# milik aplikasi\n");
    $this->terkunci = false;
    $this->app->useStoragePath("{$this->dasar}/storage");
    File::makeDirectory("{$this->dasar}/storage/framework/views", recursive: true);
    $this->assertSame('ingat', $this->periksa()['unggahan']['keadaan']);

    $this->withServerVariables(['DOCUMENT_ROOT' => "{$this->dasar}/public", 'SCRIPT_FILENAME' => "{$this->dasar}/public/index.php", 'SERVER_SOFTWARE' => 'Apache/2.4', 'REMOTE_ADDR' => self::TAMU])->sebagaiAdmin();
    $this->get('/threatwatch')->assertSee('masih versi lama')->assertSee('>Perbarui</button>', false);
    $this->get('/threatwatch/pemeriksaan')->assertSee('>Kunci sekarang</button>', false);

    $this->terkunci = true; // seperti Apache setelah bloknya diganti
    $this->post('/threatwatch/htaccess')->assertSessionHas('threatwatch', fn ($p) => str_contains($p, 'diperbarui'));
    $this->assertSame(trim(File::get(self::STUB)) . "\n\n# milik aplikasi\n", File::get("{$this->dasar}/public/.htaccess"));
    $this->get('/threatwatch')->assertDontSee('masih versi lama');
    $this->get('/threatwatch/pemeriksaan')->assertDontSee('Kunci sekarang')->assertSee('Skrip yang lolos terunggah tidak bisa dijalankan.');
  }

  public function test_penolakan_yang_dialihkan_hosting_tetap_terbaca_terkunci(): void
  {
    $this->terkunci = false;
    $this->dialihkan = true; // Apache menolak, lalu halaman galatnya tidak ada dan diteruskan ke Laravel
    $this->assertSame('baik', $this->periksa()['unggahan']['keadaan']);

    [$this->dialihkan, $this->tantangan] = [false, true]; // yang menolak bukan server web ini
    $this->assertSame('tanya', $this->periksa()['unggahan']['keadaan']);

    $this->tantangan = false;
    $this->assertSame('ingat', $this->periksa()['unggahan']['keadaan']);
  }

  #[DataProvider('galatSesaat')]
  public function test_galat_sesaat_tidak_dikira_folder_unggahan_terbuka(array $galat, bool $terkunci, string $harap): void
  {
    [$this->galat, $this->terkunci] = [['uji' => $galat], $terkunci];
    $k = $this->periksa()['unggahan'];

    $this->assertSame($harap, $k['keadaan']);
    $this->assertSame($harap === 'tanya', str_contains($k['isi'], 'Belum bisa dipastikan'));
    Sleep::assertSleptTimes($harap === 'baik' ? count($galat) : 2);
  }

  public static function galatSesaat(): array
  {
    return [
      'langsung ditolak' => [[], true, 'baik'],
      'galat, lalu ditolak' => [[503, 520], true, 'baik'],
      'belum terkunci, lalu ditolak' => [[404], true, 'baik'],
      'galat terus' => [[500, 503, 502], true, 'tanya'],
      'ditolak yang lain' => [[406, 429, 406], true, 'tanya'],
      'halaman lain' => [[200, 200, 200], true, 'tanya'],
      'dijawab server web, seperti nginx' => [[404, 404, 404], true, 'ingat'],
      'galat, lalu dijawab Laravel' => [[503, 503], false, 'ingat'],
      'dijawab Laravel terus' => [[], false, 'ingat'],
    ];
  }

  public function test_situs_yang_mati_di_tengah_pemeriksaan_tidak_dianggap_aman(): void
  {
    $this->galat = ['/.git/HEAD' => [0]];
    $k = $this->periksa();
    $this->assertSame(['tanya', 'tanya'], [$k['rahasia']['keadaan'], $k['unggahan']['keadaan']]);
    $this->assertStringContainsString('tidak bisa dibuka dari servernya sendiri', $k['rahasia']['isi']);

    // Yang sudah ketahuan terbuka tetap dilaporkan.
    [$this->putus, $this->galat, $this->berkas] = [false, ['/.git/HEAD' => [0]], ['/.env' => "APP_KEY=x\n"]];
    $k = $this->periksa();
    $this->assertSame(['buruk', 'tanya'], [$k['rahasia']['keadaan'], $k['unggahan']['keadaan']]);
    $this->berkas = [];

    // Hanya alamat itu yang galat, situsnya tetap menjawab.
    [$this->putus, $this->galat] = [false, ['/.env' => [503]]];
    $k = $this->periksa();
    $this->assertSame(['baik', 'baik'], [$k['rahasia']['keadaan'], $k['unggahan']['keadaan']]);
  }

  public function test_aturan_kunci_unggahan(): void
  {
    preg_match('~RewriteRule (\^\(\.\+/\)\?\(storage\S+) - \[F,NC\]~', File::get(self::STUB), $m);
    foreach (['storage/a.php', 'storage/foto/a.PHP', 'storage/a.php.jpg', 'storage/a.phtml', 'storage/a.php/x', 'uploads/a.php7', 'upload/b/c.phar', 'public/storage/a.php', 'storage/a.cgi', 'storage/x.sh'] as $kena) {
      $this->assertMatchesRegularExpression("~$m[1]~i", $kena);
    }
    foreach (['index.php', 'storage/a.jpg', 'storage/dok/Laporan 2026.pdf', 'storage/Budi, S.Sh.pdf', 'storage/halaman-statis/http/situs/2026/_.statis.gz', 'berita/php', 'gudang-storage/a.php', 'storage.php'] as $lolos) {
      $this->assertDoesNotMatchRegularExpression("~$m[1]~i", $lolos);
    }
  }

  public function test_layanan_luar_putus_tidak_disebut_aman(): void
  {
    $this->putus = true;
    $k = $this->periksa();

    foreach (['paket', 'rahasia', 'unggahan', 'rilis'] as $kunci) {
      $this->assertSame('tanya', $k[$kunci]['keadaan']);
      $this->assertStringStartsWith('Belum bisa diperiksa', $k[$kunci]['isi']);
    }
    $this->assertSame('Belum diperiksa.', $this->daftar([])['paket']['isi']);
  }

  public function test_paket_dan_rilis_diperiksa_sendiri_tanpa_berkas(): void
  {
    $alamat = '/threatwatch/pemeriksaan/versi';
    $this->post("$alamat/paket")->assertNotFound();
    $this->sebagaiAdmin();
    $this->get('/threatwatch/pemeriksaan')->assertOk()->assertSee('Periksa celah')->assertSee('Periksa versi');
    $this->post("$alamat/situs")->assertNotFound();

    $jumlah = count(PaketRentan::terpasang());
    $this->post("$alamat/paket")->assertSessionHas('threatwatch', "Laravel dan paket PHP: tidak ada celah yang diumumkan untuk $jumlah paket yang terpasang.");
    $this->assertSame([['paket', 'paket_waktu'], null], [array_keys(Pemeriksa::luar()), Pemeriksa::hasil()], 'berkasnya tidak ikut diperiksa');
    $this->post("$alamat/rilis")->assertSessionHas('threatwatch', 'Threatwatch ' . Threatwatch::VERSI . ': versi 1.10.2 sudah tersedia.');
    $this->get('/threatwatch/pemeriksaan')->assertSee('Belum pernah diperiksa')->assertSee('Versi 1.10.2 sudah tersedia.');

    // Sumbernya putus: hasil dan jam yang lama tetap tampil.
    $lama = Pemeriksa::luar();
    $this->travel(5)->minutes();
    $this->putus = true;
    foreach (['paket' => 'packagist.org', 'rilis' => 'github.com'] as $apa => $sumber) {
      $this->post("$alamat/$apa")->assertSessionHasErrors(['versi' => "$sumber tidak bisa dihubungi dari server ini. Coba lagi sebentar lagi."]);
    }
    $this->assertSame($lama, Pemeriksa::luar());

    // Tombol Periksa berkas tidak menanyakan paket dan rilis; yang terjadwal menanyakan semuanya.
    $this->putus = false;
    $luar = fn () => Http::recorded(fn ($r) => in_array(parse_url($r->url(), PHP_URL_HOST), ['packagist.org', 'github.com'], true))->count();
    $sebelum = $luar();
    while (! $this->post('/threatwatch/pemeriksaan/langkah')->assertOk()->json('selesai'));
    $this->assertSame([$sebelum, $lama['paket_waktu']], [$luar(), Pemeriksa::luar()['paket_waktu']]);
    $this->assertSame('baik', $this->daftar(Pemeriksa::luar())['rahasia']['keadaan']);
    $this->periksa();
    $this->assertSame([$sebelum + 2, now()->getTimestamp()], [$luar(), Pemeriksa::luar()['paket_waktu']]);
  }

  public function test_hasil_dari_versi_sebelumnya_tetap_terbaca(): void
  {
    $this->periksa();
    File::delete(Threatwatch::folder('pemeriksaan/versi.json'));
    $berkas = Threatwatch::folder('pemeriksaan/hasil.json');
    $h = json_decode(File::get($berkas), true);
    File::put($berkas, json_encode(['luar' => ['paket' => ['diperiksa' => 7, 'paket' => []], 'rilis' => '1.10.2'] + $h['luar']] + $h));

    $this->sebagaiAdmin();
    $this->get('/threatwatch/pemeriksaan')->assertOk()->assertSee('untuk 7 paket yang terpasang')->assertSee('Versi 1.10.2 sudah tersedia.');
    while (! $this->post('/threatwatch/pemeriksaan/langkah')->json('selesai'));
    $this->get('/threatwatch/pemeriksaan')->assertSee('untuk 7 paket yang terpasang')->assertSee('berkas selesai diperiksa.');
    $this->get('/threatwatch/pemeriksaan')->assertDontSee('berkas selesai diperiksa.');
  }

  public function test_setelan_aplikasi(): void
  {
    config(['app.debug' => true, 'app.url' => 'http://localhost']);
    $this->assertSame('buruk', $this->daftar([])['debug']['keadaan']);
    $this->app['env'] = 'local';
    $this->assertSame('baik', $this->daftar([])['debug']['keadaan']);

    config(['app.url' => 'https://www.contoh.go.id']);
    $this->assertArrayNotHasKey('alamat', $this->daftar([], 'contoh.go.id'));
    $this->assertStringContainsString('dibuka di lain.go.id', $this->daftar([], 'lain.go.id')['alamat']['isi']);

    $versi = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
    $akhir = (new \ReflectionClassConstant(PemeriksaKesehatan::class, 'PHP'))->getValue()[$versi];
    foreach ([-400 => 'baik', -30 => 'ingat', 5 => 'ingat'] as $hari => $harap) {
      $this->travelTo(\Illuminate\Support\Carbon::parse($akhir)->addDays($hari));
      $php = $this->daftar([])['php'];
      $this->assertSame([$harap, "PHP $versi." . PHP_RELEASE_VERSION], [$php['keadaan'], $php['judul']]);
    }
    $this->travelBack();

    $this->assertSame('baik', $this->daftar(['rilis' => Threatwatch::VERSI])['rilis']['keadaan']);
  }

  public function test_halaman_depan_yang_disisipi(): void
  {
    $this->biasa = $this->google = '<h1>Polisi tangkap bandar togel</h1><h2>Bahaya judi slot bagi pelajar</h2>';
    $this->assertSame([], $this->bahaya(), 'dua judul berita yang dilihat semua orang');

    $this->google .= '<a href="https://x.test">slot gacor</a>';
    $this->assertSame('Halaman depan (hanya terlihat oleh Google)', $this->bahaya()[0]['berkas']);
    app(Pemeriksa::class)->aman(['halaman']);
    $this->assertSame([], Pemeriksa::hasil()['bahaya']);
    $this->assertSame([], $this->bahaya(), 'sudah ditandai aman');

    $this->biasa = $this->google .= ' maxwin sbobet';
    $this->assertSame('Halaman depan', $this->bahaya()[0]['berkas']);
  }

  public function test_jenis_notifikasi_baru_menyala_di_situs_lama(): void
  {
    // Disimpan oleh versi 1.4 ke bawah: tanpa daftar jenis yang dikenal.
    app(Pengaturan::class)->simpan(['telegram' => ['token' => Crypt::encryptString('123456789:' . str_repeat('A', 35)), 'tujuan' => '-1001234567890', 'jenis' => ['blokir']]]);
    $this->assertSame(['blokir', 'pemeriksaan'], app(Telegram::class)->atur()['jenis']);

    $this->celah = ['laravel/framework' => [['advisoryId' => 'L1', 'affectedVersions' => '*', 'severity' => 'high', 'title' => 'x']], 'symfony/mime' => [['advisoryId' => 'S1', 'affectedVersions' => '*', 'severity' => 'low', 'title' => 'x']]];
    $this->periksa();
    $this->periksa();
    $kirim = Http::recorded(fn ($r) => str_contains($r->url(), 'sendMessage'))->map(fn ($r) => $r[0]['text'])->values()->all();
    $this->assertCount(1, $kirim, 'sekali saja');
    $this->assertStringContainsString('Celah paket tingkat tinggi: <code>laravel/framework</code>', $kirim[0]);
    $this->assertStringNotContainsString('symfony/mime', $kirim[0]);

    $this->sebagaiAdmin();
    $this->post('/threatwatch/notifikasi', ['tujuan' => '-1001234567890', 'jenis' => ['blokir']])->assertSessionHasNoErrors();
    $this->assertSame(['blokir'], app(Telegram::class)->atur()['jenis'], 'pilihan yang dimatikan sendiri tetap mati');
    $this->get('/threatwatch/pemeriksaan')->assertSee('laravel/framework')->assertSee('composer update laravel/framework symfony/mime -W');
  }

  /** Permintaan yang sampai ke Laravel: hanya menjawab bila rahasianya benar. */
  private function laravel(Permintaan $kirim)
  {
    $masuk = Request::create($kirim->url(), server: ['DOCUMENT_ROOT' => "{$this->dasar}/public", 'SCRIPT_FILENAME' => "{$this->dasar}/public/index.php", 'SERVER_SOFTWARE' => 'Apache', 'REMOTE_ADDR' => '127.0.0.1']
      + ($this->dialihkan && str_contains($kirim->url(), '/storage/uji-') ? ['REDIRECT_STATUS' => '403', 'REDIRECT_URL' => '/403.shtml'] : ['REDIRECT_STATUS' => '200']));
    $masuk->headers->set('X-Threatwatch-Letak', $kirim->header('X-Threatwatch-Letak')[0] ?? '');
    $jawab = Htaccess::jawab($masuk);

    return $jawab ? Http::response($jawab->getContent(), 200, array_map(fn ($h) => $h[0], $jawab->headers->all())) : Http::response('tidak ada', 404);
  }

  private function periksa(): array
  {
    while (! app(Pemeriksa::class)->langkah(30)['selesai']);
    app(\Threatwatch\Notifikasi::class)->kirim();

    return $this->daftar(Pemeriksa::luar());
  }

  private function daftar(array $luar, ?string $host = null): array
  {
    return array_column(PemeriksaKesehatan::daftar($luar, $host), null, 'kunci');
  }

  private function bahaya(): array
  {
    $this->periksa();

    return Pemeriksa::hasil()['bahaya'];
  }
}
