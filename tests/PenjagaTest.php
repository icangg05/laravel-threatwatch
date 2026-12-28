<?php

namespace Threatwatch\Tests;

use Illuminate\Auth\Events\Failed;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Threatwatch\BotResmi;
use Threatwatch\DaftarBlokir;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;
use Threatwatch\Pencatat;
use Threatwatch\Pengaturan;
use Threatwatch\TautanMasuk;
use Threatwatch\Threatwatch;

class PenjagaTest extends TestCase
{
  public function test_hanya_kejadian_yang_dicatat_bukan_kunjungan_biasa(): void
  {
    $this->get('/cari?q=ktp', ['CF-IPCountry' => 'ID'])->assertOk();
    $this->assertSame(0, Kunjungan::count());

    $this->get('/tidak-ada?q=ktp&token=rahasia123', ['CF-IPCountry' => 'ID'])->assertNotFound();
    $k = Kunjungan::sole();
    $this->assertSame(['tidak_ada', self::TAMU, 'ID', 404, '/tidak-ada?q=ktp&token=***'], [$k->jenis, $k->ip, $k->negara, $k->status, $k->alamat]);
  }

  public function test_berkas_yang_dicari_sendiri_oleh_peramban_tidak_dicatat(): void
  {
    $this->lindungi(['banyak_404' => 3]);
    foreach (['/favicon.ico', '/app-ads.txt', '/llms-full.txt', '/.well-known/passkey-endpoints', '/apple-touch-icon-120x120-precomposed.png', '/Autodiscover/Autodiscover.xml'] as $alamat) {
      $this->get($alamat)->assertNotFound();
    }
    $this->assertSame(0, Kunjungan::count());

    $this->get('/.well-known/cache.php')->assertNotFound();
    $this->get('/unduh/ads.txt')->assertNotFound();
    $this->assertSame(['serangan', 'tidak_ada'], Kunjungan::orderBy('id')->pluck('jenis')->all());
  }

  public function test_ip_terblokir_ditolak_dan_jalan_darurat_membukanya(): void
  {
    $this->assertNull(app(DaftarBlokir::class)->blokir(self::TAMU, 3600, 'Cari webshell', 'manual', 'Budi'));

    $this->get('/')->assertForbidden()->assertSee('Akses dibatasi')->assertHeader('Cache-Control', 'no-store, private');
    $this->getJson('/')->assertForbidden()->assertJsonStructure(['message']);
    $this->dari('36.85.1.3')->get('/')->assertOk();
    $this->dari(self::TAMU);
    $this->assertSame(1, Kunjungan::where('jenis', 'diblokir')->count(), 'sekali per menit saja');

    File::delete($this->berkasBlokir(self::TAMU));
    $this->get('/')->assertOk();
    app(DaftarBlokir::class)->selaraskan();
    $this->assertSame('berkasnya dihapus', Blokir::sole()->dilepas_oleh);
  }

  public function test_blokir_habis_waktunya(): void
  {
    app(DaftarBlokir::class)->blokir(self::TAMU, 3600, 'x');
    $this->travel(59)->minutes();
    $this->get('/')->assertForbidden();
    $this->travel(2)->minutes();
    $this->get('/')->assertOk();
    $this->assertFileDoesNotExist($this->berkasBlokir(self::TAMU), 'Apache tidak membaca tanggal, jadi berkasnya harus hilang');
  }

  public function test_ipv6_diblokir_satu_jaringan(): void
  {
    app(DaftarBlokir::class)->blokir('2404:c0:1:2:aaaa::1', null, 'x');
    $this->assertFileExists($this->berkasBlokir('2404:c0:1:2'));
    $this->assertStringEqualsFile(Threatwatch::folder('.gitignore'), "*\n");
    $this->dari('2404:c0:1:2:bbbb::9')->get('/')->assertForbidden();
    $this->dari('2404:c0:1:3::9')->get('/')->assertOk();

    app(DaftarBlokir::class)->lepas('2404:c0:1:2:cccc::5');
    $this->dari('2404:c0:1:2:aaaa::1')->get('/')->assertOk();
  }

  public function test_folder_blokir_yang_hilang_dipulihkan_dari_riwayat(): void
  {
    app(DaftarBlokir::class)->blokir(self::TAMU, null, 'x');
    File::deleteDirectory(Threatwatch::folder());
    $this->get('/')->assertForbidden();
  }

  public function test_ip_yang_tidak_boleh_diblokir(): void
  {
    $this->lindungi(['daftar_putih' => ['203.0.112.0/24']]);
    foreach (['127.0.0.1', '192.168.1.5', '172.64.1.1', '203.0.112.9', 'bukan-ip', '../../.env'] as $ip) {
      $this->assertNotNull(app(DaftarBlokir::class)->blokir($ip, 60, 'x'), $ip);
    }
    $this->assertSame(0, Blokir::count());
  }

  public function test_mode_pantau_hanya_mengusulkan(): void
  {
    for ($i = 0; $i < 4; $i++) {
      $this->get("/cari?q=$i'+OR+'1'='1")->assertOk();
    }
    $this->assertSame(4, Kunjungan::where('jenis', 'serangan')->count());
    $this->assertTrue(Blokir::sole()->usulan);
    $this->assertSame(1, Threatwatch::jumlahBaru());
    $this->get('/')->assertOk();
  }

  public function test_mode_lindungi_menolak_lalu_memblokir_setelah_tiga_serangan(): void
  {
    $this->lindungi();
    $this->get("/cari?q=1'+OR+'1'='1")->assertForbidden()->assertSee('menyerupai serangan');
    $this->get('/')->assertOk();
    $this->get('/.env')->assertForbidden();
    $this->get('/cache.php')->assertForbidden()->assertSee('jaringan Anda');
    $this->get('/')->assertForbidden()->assertSee('jaringan Anda');

    $b = Blokir::sole();
    $this->assertSame(['otomatis', false, 'Cari webshell (cache.php, dll)'], [$b->sumber, $b->usulan, $b->alasan]);
    $this->assertEqualsWithDelta(48, now()->diffInHours($b->sampai), 0.1);
  }

  /** Tiga serangan, lalu blokir yang dihasilkannya: [lamanya dalam jam (null = permanen), alasannya]. */
  private function hukumanBerikutnya(string $ip = self::TAMU): array
  {
    $this->get("/cari?q=1'+OR+'1'='1")->assertForbidden();
    $this->get('/.env')->assertForbidden();
    $this->get('/cache.php')->assertForbidden();
    $b = Blokir::aktif()->where('jaring', $ip)->sole();

    return [$b->sampai ? (int) round(now()->diffInHours($b->sampai)) : null, $b->alasan];
  }

  public function test_hukuman_bertingkat_untuk_penyerang_yang_kembali(): void
  {
    $this->lindungi();
    $alasan = 'Cari webshell (cache.php, dll)';
    $this->assertSame([48, $alasan], $this->hukumanBerikutnya());
    $this->travel(49)->hours();
    $this->assertSame([7 * 24, "Blokir ke-2: $alasan"], $this->hukumanBerikutnya());
    // Jarak antarblokir yang dilihat, bukan umur blokir pertamanya.
    foreach ([[7 + 85, 3], [30 + 85, 4], [30 + 1, 5]] as [$hari, $ke]) {
      $this->travel($hari)->days();
      $this->get('/')->assertOk();
      $this->assertSame([30 * 24, "Blokir ke-$ke: $alasan"], $this->hukumanBerikutnya(), 'tidak pernah otomatis permanen');
    }

    app(DaftarBlokir::class)->lepas(self::TAMU, 'Budi');
    $this->travel(5)->seconds();
    $this->assertSame([48, $alasan], $this->hukumanBerikutnya(), 'dilepas = dianggap salah blokir, hitungannya kembali ke awal');
  }

  public function test_hitungan_hukuman_kembali_ke_awal(): void
  {
    $this->lindungi();
    $this->assertSame(48, $this->hukumanBerikutnya()[0]);
    $this->travel(2 + 91)->days();
    $this->assertSame(48, $this->hukumanBerikutnya()[0], '90 hari tidak menyerang');

    // Blokirnya habis, lalu usulan berikutnya (sempat kembali ke mode pantau) dinilai bukan penyerang.
    $this->travel(3)->days();
    app(DaftarBlokir::class)->usulkan(self::TAMU, 'x');
    app(DaftarBlokir::class)->lepas(self::TAMU, 'Budi');
    $this->travel(2)->hours();
    $this->assertSame(48, $this->hukumanBerikutnya()[0], 'usulannya diabaikan');

    $this->travel(3)->days();
    $this->lindungi(['bertingkat' => false]);
    $this->assertSame([48, 'Cari webshell (cache.php, dll)'], $this->hukumanBerikutnya(), 'dimatikan');
  }

  public function test_blokir_yang_ikut_dihitung_dalam_hukuman(): void
  {
    $this->lindungi();
    $daftar = app(DaftarBlokir::class);
    $daftar->blokir(self::TAMU, 3600, 'Salah sandi 10 kali dalam 1 jam', 'login');
    $this->travel(2)->hours();
    $this->assertSame(48, $this->hukumanBerikutnya()[0], 'blokir karena login tidak ikut');

    // Diperpanjang tangan selagi berlaku: tetap satu hukuman, bukan dua.
    $daftar->blokir(self::TAMU, 5 * 86400, 'x', 'manual', 'Budi');
    $this->travel(6)->days();
    $this->assertSame(7 * 24, $this->hukumanBerikutnya()[0]);

    $this->travel(8)->days();
    $this->assertSame([1, 'Coba login nama terlarang: admin'], $this->loginTerlarang(), 'dua kali dihukum karena serangan tidak memperberat login');
  }

  /** @return array{int, string} lama blokir (jam) dan alasannya, setelah mencoba login dengan nama terlarang */
  private function loginTerlarang(): array
  {
    $this->withoutMiddleware([\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class])->post('/login', ['email' => 'admin', 'password' => 'x'])->assertForbidden();
    $b = Blokir::aktif()->sole();

    return [(int) round(now()->diffInHours($b->sampai)), $b->alasan];
  }

  public function test_blokir_login_bertingkat_paling_lama_sehari(): void
  {
    $alasan = 'Coba login nama terlarang: admin';
    $this->assertSame([1, $alasan], $this->loginTerlarang(), 'berlaku juga di mode pantau');
    $this->travel(2)->hours();
    $this->get('/')->assertOk();
    $this->assertSame([6, "Blokir ke-2: $alasan"], $this->loginTerlarang());
    foreach ([3, 4] as $ke) {
      $this->travel(2)->days();
      $this->assertSame([24, "Blokir ke-$ke: $alasan"], $this->loginTerlarang());
    }

    $this->lindungi();
    $this->travel(2)->days();
    $this->assertSame(48, $this->hukumanBerikutnya()[0], 'blokir login tidak memperberat serangan');

    $this->travel(2 + 8)->days();
    $this->assertSame([1, $alasan], $this->loginTerlarang(), '7 hari tanpa blokir login');
    $this->travel(2)->hours();
    $this->assertSame(6, $this->loginTerlarang()[0]);
    app(DaftarBlokir::class)->lepas(self::TAMU, 'Budi');
    $this->travel(5)->seconds();
    $this->assertSame([1, $alasan], $this->loginTerlarang(), 'dilepas');
  }

  public function test_lama_blokir_tidak_pernah_lebih_pendek_dari_pengaturan(): void
  {
    foreach ([86400 => [24, 24, 24], 172800 => [48, 48, 48], 21600 => [6, 6, 24]] as $detik => $harap) {
      $this->dari("36.85.7.$harap[0]")->lindungi(['lama_blokir_login' => $detik]);
      foreach ($harap as $jam) {
        $this->assertSame($jam, $this->loginTerlarang()[0], "login diatur $detik detik");
        $this->travel(3)->days();
      }
    }

    foreach ([10 => [10, 10, 30], 5 => [5, 7, 30]] as $hari => $harap) {
      $this->dari($ip = "36.85.8.$hari")->lindungi(['lama_blokir' => $hari * 86400]);
      foreach ($harap as $lama) {
        $this->assertSame($lama * 24, $this->hukumanBerikutnya($ip)[0], "serangan diatur $hari hari");
        $this->travel(31)->days();
      }
    }

    $this->dari('36.85.7.1')->lindungi(['lama_blokir_login' => 3600, 'bertingkat' => false]);
    foreach ([1, 1, 1] as $jam) {
      $this->assertSame([$jam, 'Coba login nama terlarang: admin'], $this->loginTerlarang(), 'hukuman bertingkat dimatikan');
      $this->travel(2)->hours();
    }
  }

  public function test_permintaan_yang_datang_bersamaan_hanya_menghasilkan_satu_blokir(): void
  {
    $this->lindungi();
    $daftar = app(DaftarBlokir::class);
    // Selagi permintaan ini diproses, admin sudah memblokir IP yang sama secara permanen.
    Route::get('/lambat.php', function () use ($daftar) {
      $daftar->blokir(self::TAMU, null, 'x', 'manual', 'Budi');
      abort(404);
    });
    $this->get('/wp-login.php')->assertNotFound();
    $this->get('/xmlrpc.php')->assertNotFound();
    $this->get('/lambat.php')->assertForbidden()->assertSee('jaringan Anda');
    $this->assertSame([null, 'x'], [Blokir::sole()->sampai, Blokir::sole()->alasan]);
    $this->assertSame('diblokir', Kunjungan::latest('id')->first()->jenis);

    $this->assertNull($daftar->blokir(self::TAMU, 60, 'y'), 'sudah terblokir, bukan ditolak');
    $this->assertSame(1, Blokir::count());
    $daftar->blokir(self::TAMU, 60, 'z', 'manual', 'Budi');
    $this->assertSame('z', Blokir::aktif()->sole()->alasan, 'admin tetap bisa mengganti blokirnya');
  }

  /** Jawaban sudah siap, tetapi terminate() belum sempat jalan: di situlah permintaan pemindai berikutnya tiba. */
  private function sebelumSelesai(string $alamat): array
  {
    $permintaan = Request::create($alamat, server: ['REMOTE_ADDR' => self::TAMU]);
    $kernel = $this->app->make(\Illuminate\Contracts\Http\Kernel::class);
    $respons = $kernel->handle($permintaan);

    return [$respons->getStatusCode(), fn () => $kernel->terminate($permintaan, $respons)];
  }

  public function test_serangan_dinilai_sebelum_dijawab(): void
  {
    $this->lindungi();
    $jawaban = array_map($this->sebelumSelesai(...), ['/docker-compose.yml', '/phpinfo.php', '/composer.json', '/info.php']);
    $this->assertSame([404, 404, 403, 403], array_column($jawaban, 0));
    $this->assertSame(['/docker-compose.yml', '/phpinfo.php', '/composer.json'], Kunjungan::orderBy('id')->pluck('alamat')->all());

    array_map(fn ($j) => $j[1](), $jawaban);
    $this->assertEquals(['serangan' => 3, 'diblokir' => 1], Kunjungan::pluck('jenis')->countBy()->all(), 'tidak dicatat dua kali');
    $this->assertSame('Cari file rahasia (.env, .git)', Blokir::sole()->alasan);
    $this->assertSame([[404, false], [404, false], [403, true], [403, false]], $this->pemicu(), 'yang tercatat sama dengan yang dikirim');
  }

  /** @return array<array{int, bool}> status dan tanda pemicu tiap baris, dari yang pertama */
  private function pemicu(): array
  {
    return Kunjungan::orderBy('id')->get()->map(fn (Kunjungan $k) => [$k->status, $k->memblokir])->all();
  }

  public function test_hanya_kejadian_yang_memblokir_yang_ditandai(): void
  {
    $daftar = app(DaftarBlokir::class);
    $this->assertSame([null, true], [$daftar->blokir('36.85.1.9', 60, 'x'), $daftar->baru]);
    $this->assertSame([null, false], [$daftar->blokir('36.85.1.9', 60, 'x'), $daftar->baru], 'permintaan lain sudah duluan');
    $this->assertSame([true, false], [$daftar->blokir('bukan-ip', 60, 'x') !== null, $daftar->baru]);

    app(Pengaturan::class)->simpan(['banyak_404' => 3]);
    foreach (['/a', '/b', '/c'] as $alamat) {
      $this->get($alamat)->assertNotFound();
    }
    $this->assertSame([[404, false], [404, false], [404, false]], $this->pemicu(), 'mode pantau hanya mengusulkan');

    Kunjungan::query()->delete();
    Blokir::query()->delete();
    $this->lindungi(['banyak_404' => 3]);
    foreach (['/a', '/b', '/c'] as $alamat) {
      $this->get($alamat)->assertNotFound();
    }
    $this->get('/')->assertForbidden();
    $this->assertSame([[404, false], [404, false], [404, true], [403, false]], $this->pemicu(), 'dinilai setelah halamannya terkirim');
  }

  /** composer update tanpa threatwatch:install: kolom tandanya belum ada. */
  public function test_kolom_pemicu_belum_ada_tidak_mengganggu_pemblokiran(): void
  {
    $this->lindungi();
    Schema::table('threatwatch_kunjungan', fn ($t) => $t->dropColumn('memblokir'));
    $this->assertSame([404, 404, 403, 403], array_map(fn ($a) => $this->get($a)->status(), ['/docker-compose.yml', '/phpinfo.php', '/composer.json', '/info.php']));
    $this->assertSame([404, 404, 403, 403], Kunjungan::orderBy('id')->pluck('status')->all());
  }

  public function test_mode_pantau_menilai_serangan_sesudah_dijawab(): void
  {
    $jawaban = array_map($this->sebelumSelesai(...), ['/.env', '/phpinfo.php', '/composer.json', '/info.php']);
    $this->assertSame([[404, 404, 404, 404], 0], [array_column($jawaban, 0), Kunjungan::count()]);

    array_map(fn ($j) => $j[1](), $jawaban);
    $this->assertSame([4, true], [Kunjungan::where('jenis', 'serangan')->count(), Blokir::sole()->usulan]);
  }

  public function test_config_lama_tetap_mendapat_hukuman_bertingkat(): void
  {
    config(['threatwatch.aturan' => array_diff_key(config('threatwatch.aturan'), ['bertingkat' => 1])]);
    $aturan = $this->app->make(Pengaturan::class);
    $this->assertTrue($aturan->ambil('bertingkat'));
    $aturan->simpan(['bertingkat' => false]);
    $this->assertFalse($this->app->make(Pengaturan::class)->ambil('bertingkat'));
  }

  public function test_serangan_yang_sama_persis_tetap_dihitung(): void
  {
    $this->withoutMiddleware([\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class]);
    $this->lindungi();
    foreach ([404, 404, 403] as $status) {
      $this->get('/wp-login.php')->assertStatus($status);
    }
    $this->get('/')->assertForbidden();
    $this->assertSame('Cari celah WordPress', Blokir::sole()->alasan);

    $this->dari('36.85.1.3');
    foreach (range(1, 3) as $_) {
      $this->post('/kontak', ['isi' => "1' OR '1'='1"])->assertForbidden();
    }
    $this->get('/')->assertForbidden();

    // Hitungannya satu jam terakhir.
    $this->dari('36.85.1.4');
    foreach ([0, 0, 61, 0] as $menit) {
      $this->travel($menit)->minutes();
      $this->get('/xmlrpc.php')->assertNotFound();
    }
    $this->get('/xmlrpc.php')->assertForbidden();
  }

  public function test_gambar_yang_diminta_ulang_oleh_peramban_dihitung_sekali(): void
  {
    $this->lindungi();
    foreach (range(1, 6) as $i) {
      $this->get("/wp-content/themes/lama/images/besar.png?v=$i")->assertNotFound();
    }
    $this->assertSame(6, Kunjungan::where('jenis', 'serangan')->count());
    $this->get('/')->assertOk();
    $this->get('/wp-content/themes/lama/style.css')->assertNotFound();
    $this->get('/wp-login.php')->assertForbidden();
  }

  public function test_config_json_yang_diminta_ulang_oleh_halamannya_dihitung_sekali(): void
  {
    $this->lindungi();
    foreach (range(1, 6) as $i) {
      $this->get('/config.json')->assertNotFound();
    }
    $this->get('/')->assertOk();
    $this->get('/composer.json')->assertNotFound();
    $this->get('/composer.json')->assertForbidden();
  }

  public function test_berkas_blokir_ditulis_utuh_dan_tanpa_sisa(): void
  {
    $daftar = app(DaftarBlokir::class);
    $daftar->blokir('2404:c0:1:2:aaaa::1', 3600, 'Cari "webshell" (cache.php, dll)');
    $daftar->blokir('2404:c0:1:2:aaaa::1', null, 'x', 'manual', 'Budi');
    $berkas = array_map(basename(...), File::files(dirname($this->berkasBlokir('x'))));
    $this->assertEqualsCanonicalizing(['2404:c0:1:2:aaaa::1', '2404:c0:1:2'], $berkas);
    foreach ($berkas as $nama) {
      $this->assertSame(['ip' => '2404:c0:1:2:aaaa::1', 'sampai' => null, 'alasan' => 'x'], json_decode(File::get($this->berkasBlokir($nama)), true));
      $this->assertSame('0644', substr(sprintf('%o', fileperms($this->berkasBlokir($nama))), -4), 'Apache harus bisa melihatnya');
    }
  }

  public function test_kiriman_tamu_diperiksa_kiriman_admin_tidak(): void
  {
    $this->withoutMiddleware([\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class]);
    $this->lindungi();
    $this->post('/kontak', ['isi' => "O'Brien bertanya soal 'KTP'"])->assertOk();
    $this->post('/kontak', ['isi' => "Uji' OR '1'='1"])->assertForbidden();
    $this->actingAs($this->akun())->post('/kontak', ['isi' => '<script>sematan()</script>'])->assertOk();
    $this->assertSame(1, Kunjungan::where('jenis', 'serangan')->count());
  }

  public function test_halaman_asal_form_dicatat(): void
  {
    $this->withoutMiddleware([\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class]);
    $jahat = ['isi' => "Uji' OR '1'='1"];
    $livewire = fn (mixed $jalur) => ['components' => [['snapshot' => json_encode(['memo' => ['path' => $jalur]]), 'updates' => $jahat]]];
    $asal = fn () => Kunjungan::orderByDesc('id')->first()->asal;

    $this->postJson('/kontak', $livewire('ppid/permohonan'), ['Referer' => 'http://localhost/lain'])->assertOk();
    $this->assertSame('/ppid/permohonan', $asal());
    $this->postJson('/kontak', $livewire('/'))->assertOk();
    $this->assertSame('/', $asal());
    $this->postJson('/kontak', $livewire(['x']))->assertOk();
    $this->assertNull($asal());

    foreach ([['http://localhost/hubungi?token=abc', '/hubungi'], ['http://localhost', '/'], ['http://localhost/kontak', null], ['https://lain.test/hubungi', null], ['http://:80', null], ['', null]] as [$rujukan, $harap]) {
      $this->post('/kontak', $jahat, ['Referer' => $rujukan])->assertOk();
      $this->assertSame($harap, $asal(), $rujukan);
    }
    $this->post('/kontak', $jahat, ['Referer' => TautanMasuk::alamat()]);
    $this->assertSame('/threatwatch/***', $asal());
    $this->get('/.env', ['Referer' => 'http://localhost/hubungi']);
    $this->assertNull($asal());

    $this->sebagaiAdmin();
    $this->get('/threatwatch/lalu-lintas?cari=ppid/permo')->assertSee('dari</span> /ppid/permohonan</div>', false)->assertSee('ke /kontak</div>', false)->assertDontSee('dari</span> /hubungi', false);
  }

  public function test_banyak_404(): void
  {
    $this->lindungi(['banyak_404' => 5]);
    for ($i = 0; $i < 5; $i++) {
      $this->get("/tidak-ada-$i")->assertNotFound();
    }
    $this->get('/')->assertForbidden();
    $this->assertSame('Banyak 404, pemindai otomatis', Blokir::sole()->alasan);
  }

  public function test_batas_404_bawaan_tiga_puluh_alamat_dalam_semenit(): void
  {
    $this->lindungi();
    $this->travelTo(now()->startOfMinute()->addSeconds(50)); // 60 detik terakhir, jadi pergantian menit tidak memutus hitungannya
    for ($i = 1; $i <= 29; $i++) {
      $this->get("/tidak-ada-$i")->assertNotFound();
      $i === 15 && $this->travel(20)->seconds();
    }
    $this->get('/tidak-ada-29?ulang=1')->assertNotFound();
    $this->get('/')->assertOk();
    $this->get('/tidak-ada-30')->assertNotFound();
    $this->get('/')->assertForbidden();

    $this->dari('36.85.1.3');
    for ($i = 1; $i <= 40; $i++) { // pelan: 40 alamat dalam dua menit
      $this->get("/tidak-ada-$i")->assertNotFound();
      $i === 20 && $this->travel(61)->seconds();
    }
    $this->get('/')->assertOk();
  }

  public function test_halaman_yang_rusak_tidak_membuat_pembacanya_diblokir(): void
  {
    $this->lindungi(['banyak_404' => 10]);
    foreach (range(1, 40) as $i) {
      $this->get("/foto/kegiatan-$i.jpg")->assertNotFound();
      $this->get("/build/assets/bagian-$i.js?v=2")->assertNotFound();
      $this->get("/api/pemberitahuan?ke=$i")->assertNotFound();
    }
    $this->get('/')->assertOk();
    $this->assertSame(0, Blokir::count());
    $this->assertSame(120, Kunjungan::where('jenis', 'tidak_ada')->count(), 'tetap terlihat di Log Keamanan');

    foreach (range(1, 9) as $i) { // yang di atas sudah terhitung satu alamat
      $this->get("/tebakan-$i")->assertNotFound();
    }
    $this->get('/')->assertForbidden();
  }

  public function test_permintaan_beruntun_ditahan_sampai_menit_berikutnya(): void
  {
    $this->lindungi(['permintaan_per_menit' => 3]);
    $this->travelTo(now()->startOfMinute());
    for ($i = 0; $i < 3; $i++) {
      $this->get('/')->assertOk();
    }
    $this->get('/')->assertStatus(429)->assertHeader('Retry-After');
    $this->dari('36.85.1.3')->get('/')->assertOk();
    $this->assertSame(0, Blokir::count());
  }

  public function test_googlebot_asli_tidak_diblokir_yang_palsu_diblokir(): void
  {
    $this->lindungi(['banyak_404' => 2]);
    $google = ['User-Agent' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'];
    $this->app->bind(BotResmi::class, fn () => new BotResmi(
      fn ($ip) => $ip === '66.249.66.1' ? 'crawl-66-249-66-1.googlebot.com' : 'googlebot.com.jahat.example',
      fn ($nama) => $nama === 'crawl-66-249-66-1.googlebot.com' ? ['66.249.66.1'] : [],
    ));
    foreach (['66.249.66.1' => 200, self::TAMU => 403] as $ip => $status) {
      $this->dari($ip);
      $this->get('/a', $google);
      $this->get('/b', $google);
      $this->get('/', $google)->assertStatus($status);
    }
  }

  public function test_salah_sandi_enam_kali_diblokir_walau_mode_pantau(): void
  {
    $this->withoutMiddleware([\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class]);
    $this->akun();
    for ($i = 0; $i < 5; $i++) {
      $this->post('/login', ['email' => 'budi@contoh.go.id', 'password' => 'salah-sekali'])->assertStatus(422);
      $i % 3 === 2 && $this->travel(61)->seconds(); // tiap tiga kali salah, login ditahan 60 detik
    }
    $this->get('/')->assertOk();
    $this->post('/login', ['email' => 'budi@contoh.go.id', 'password' => 'salah-sekali'])->assertForbidden()->assertSee('Akses dibatasi');
    $this->get('/')->assertForbidden();
    $this->assertSame([422, 403], Kunjungan::where('jenis', 'login_gagal')->distinct()->orderByDesc('status')->pluck('status')->all());
    $this->assertSame([5 => [403, true]], array_filter($this->pemicu(), fn ($b) => $b[1]), 'hanya kegagalan keenam yang ditandai');

    $this->assertSame('Salah sandi 6 kali dalam 1 jam', Blokir::sole()->alasan);
    $k = Kunjungan::where('jenis', 'login_gagal')->first();
    $this->assertSame(['budi@contoh.go.id', 'Sandi salah'], [$k->pengguna, $k->aturan]);
    $this->assertStringNotContainsString('salah-sekali', Kunjungan::all()->toJson());
  }

  public function test_nama_terlarang_langsung_diblokir_kecuali_ada_akunnya(): void
  {
    $this->withoutMiddleware([\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class]);
    $this->akun('root');
    $this->post('/login', ['email' => 'root', 'password' => 'x'])->assertStatus(422);
    $this->get('/')->assertOk();
    $this->post('/login', ['email' => ' Admin ', 'password' => 'x'])->assertForbidden()->assertSee('Akses dibatasi');
    $this->get('/')->assertForbidden();
    $this->assertSame('Coba login nama terlarang: admin', Blokir::sole()->alasan);

    $this->dari('36.85.1.3')->postJson('/login', ['email' => 'admin', 'password' => 'x'])->assertForbidden()->assertJsonStructure(['message']);
    $this->dari('127.0.0.1')->post('/login', ['email' => 'admin', 'password' => 'x'])->assertStatus(422);
    $this->get('/')->assertOk();
  }

  public function test_nama_terlarang_dalam_bentuk_email(): void
  {
    $this->withoutMiddleware([\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class]);
    Route::middleware('web')->post('/login-sendiri', function (Request $r) {
      event(new Failed('guard-buatan', null, ['email' => $r->input('email')]));

      return response('salah', 422);
    });
    $this->akun('admin@contoh.go.id');
    $coba = fn (string $email, string $alamat = '/login') => $this->post($alamat, ['email' => $email, 'password' => 'x']);

    // Pemilik akun yang salah menulis domainnya, nama yang hanya mirip, dan penyedia akun yang tidak bisa ditanyai.
    $coba('Admin@contoh.com')->assertStatus(422);
    $coba('adminkeuangan@contoh.com')->assertStatus(422);
    $coba('root@contoh.com', '/login-sendiri')->assertStatus(422);
    $this->get('/')->assertOk();

    $coba('SuperAdmin@gmail.com')->assertForbidden()->assertSee('Akses dibatasi');
    $this->get('/')->assertForbidden();
    $this->assertSame('Coba login nama terlarang: superadmin', Blokir::sole()->alasan);
    $this->assertSame('SuperAdmin@gmail.com', Kunjungan::where(['jenis' => 'login_gagal', 'status' => 403])->sole()->pengguna);
  }

  public function test_kesalahan_sebelum_blokirnya_dilepas_tidak_dihitung_lagi(): void
  {
    $this->withoutMiddleware([\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class]);
    app(Pengaturan::class)->simpan(['gagal_login' => 3]);
    $salah = fn () => $this->post('/login', ['email' => uniqid() . '@contoh.go.id', 'password' => 'x']);
    $salah()->assertStatus(422);
    $salah()->assertStatus(422);
    $salah()->assertForbidden();

    $this->travel(5)->minutes();
    app(DaftarBlokir::class)->lepas(self::TAMU, 'Budi');
    $this->travel(5)->seconds();
    $salah()->assertStatus(422);
    $salah()->assertStatus(422);
    $salah()->assertForbidden();
  }

  public function test_login_berhasil_dicatat(): void
  {
    $this->withoutMiddleware([\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class]);
    $this->akun();
    $this->post('/login', ['email' => 'budi@contoh.go.id', 'password' => 'rahasia-benar'])->assertOk();
    $this->assertSame('budi@contoh.go.id', Kunjungan::where('jenis', 'login_berhasil')->sole()->pengguna);
  }

  public function test_daftar_putih_tidak_diperiksa(): void
  {
    $this->lindungi(['daftar_putih' => [self::TAMU]]);
    $this->get("/cari?q=1'+OR+'1'='1")->assertOk();
    $this->assertSame(0, Kunjungan::where('jenis', 'serangan')->count());
  }

  public function test_situs_tetap_jalan_tanpa_tabel_dan_blokir_tetap_berlaku(): void
  {
    foreach (['kunjungan', 'blokir', 'pengaturan'] as $tabel) {
      Schema::drop("threatwatch_$tabel");
    }
    $this->get('/')->assertOk();
    $this->assertSame(0, Threatwatch::jumlahBaru());
    app(DaftarBlokir::class)->blokir(self::TAMU, 3600, 'x');
    $this->get('/')->assertForbidden();
  }

  public function test_bisa_dimatikan(): void
  {
    app(DaftarBlokir::class)->blokir(self::TAMU, 3600, 'x');
    config(['threatwatch.aktif' => false]);
    $this->get('/')->assertOk();
    $this->assertSame(0, Kunjungan::count());
  }

  public function test_catatan_lama_dibuang(): void
  {
    $this->get('/lama');
    $this->travel(15)->days();
    $this->get('/baru');
    app(Pencatat::class)->bersihkan();
    $this->assertSame(['/baru'], Kunjungan::pluck('alamat')->all());

    config(['threatwatch.simpan_baris' => 2]);
    foreach (range(1, 4) as $i) {
      $this->get("/baru?q=$i");
    }
    app(Pencatat::class)->bersihkan();
    $this->assertSame(['/baru?q=3', '/baru?q=4'], Kunjungan::orderBy('id')->pluck('alamat')->all());
  }

  public function test_perintah_artisan(): void
  {
    $this->artisan('threatwatch:block', ['ip' => self::TAMU, '--jam' => 2])->assertSuccessful();
    $this->get('/')->assertForbidden();
    $this->artisan('threatwatch:status')->expectsOutputToContain(self::TAMU)->assertSuccessful();
    $this->artisan('threatwatch:unblock', ['ip' => self::TAMU])->assertSuccessful();
    $this->get('/')->assertOk();
    $this->artisan('threatwatch:block', ['ip' => '127.0.0.1'])->assertFailed();
  }
}
