<?php

namespace Threatwatch\Tests;

use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Threatwatch\AlamatIp;
use Threatwatch\BotResmi;
use Threatwatch\DaftarBlokir;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;
use Threatwatch\Pengaturan;
use Threatwatch\Tampilan;
use Threatwatch\TautanMasuk;
use Threatwatch\Telegram;

class DasborTest extends TestCase
{
  protected function setUp(): void
  {
    parent::setUp();
    $this->withoutMiddleware([ValidateCsrfToken::class]);
  }

  public function test_hanya_untuk_akun_threatwatch(): void
  {
    foreach ([null, $this->akun()] as $pengguna) {
      $pengguna && $this->actingAs($pengguna);
      $this->get('/threatwatch')->assertNotFound();
      $this->getJson('/threatwatch/lalu-lintas?sejak=0')->assertNotFound();
      $this->post('/threatwatch/blokir', ['ip' => '36.85.1.3', 'lama' => 0, 'alasan' => 'x'])->assertNotFound();
      $this->post('/threatwatch/blokir/massal', ['tindakan' => 'lepas', 'id' => [1]])->assertNotFound();
      $this->post('/threatwatch/lalu-lintas/blokir', ['lama' => 0, 'id' => [1]])->assertNotFound();
      $this->getJson('/threatwatch/pemilik-ip?ip=36.85.1.3')->assertNotFound();
    }
    $this->assertSame(0, Blokir::count());
  }

  public function test_semua_halaman_terbuka(): void
  {
    $this->get("/cari?q=1'+OR+'1'='1", ['User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64) Chrome/143.0 Safari/537.36']);
    $this->get('/cari?q=<b>x</b><script>alert(1)</script>');
    app(DaftarBlokir::class)->blokir('36.85.9.9', 90000, 'Cari webshell (cache.php, dll)');
    app(DaftarBlokir::class)->blokir('2404:c0:1:2::1', null, 'x', 'manual', 'Budi');
    app(DaftarBlokir::class)->blokir('36.85.9.10', 60, 'x');
    app(DaftarBlokir::class)->lepas('36.85.9.10', 'Budi');
    app(DaftarBlokir::class)->usulkan('36.85.9.11', 'Banyak 404, pemindai otomatis');

    $this->sebagaiAdmin();
    $this->get('/threatwatch')->assertOk()->assertSee('Serangan hari ini')->assertSee('Alamat tidak ditemukan hari ini')->assertDontSee('404 hari ini')->assertSee('Mode pantau')->assertSee(self::TAMU)->assertHeader('Cache-Control', 'no-store, private');
    $this->get('/threatwatch/lalu-lintas')->assertOk()->assertSee('Chrome 143 · Windows')->assertSee('SQL injection')->assertDontSee('<script>alert(1)', false);
    $this->get('/threatwatch/blokir')->assertOk()->assertSee('2404:c0:1:2::/64')->assertSee('Permanen')->assertSee('1 hari 1 jam lagi')->assertSee('36.85.9.11')->assertDontSee('36.85.9.10')
      ->assertSee('?asal=otomatis"', false)->assertSee('?asal=permanen"', false)
      ->assertSee('id="dialog-yakin"', false)->assertSee('data-yakin="Blokir IP ini?"', false)->assertSee('data-yakin="Jadikan permanen?"', false)->assertSee('data-yakin="Lepas blokir IP ini?"', false)->assertSee('data-yakin="Abaikan usulan ini?"', false)
      ->assertSee('Buka semua')->assertSee('IP: 2404:c0:1:2::1')->assertSee('Diblokir permanen')->assertSee('Diblokir sampai ');
    $this->get('/threatwatch/pengaturan')->assertOk()->assertSee('Nama terlarang');
    $this->assertSame(0, Kunjungan::where('alamat', 'like', '/threatwatch%')->where('jenis', '!=', 'login_berhasil')->count(), 'dasbor tidak mencatat dirinya sendiri');
  }

  public function test_bendera_ip_terblokir_dan_nama_yang_ditebak(): void
  {
    $this->get('/cari', ['CF-IPCountry' => 'XX']);
    $this->post('/login', ['email' => 'administrator', 'password' => 'x'], ['CF-IPCountry' => 'NL']);
    $this->dari('36.85.7.7')->sebagaiAdmin(); // IP yang tadi sudah diblokir
    $this->get('/threatwatch/lalu-lintas')->assertOk()
      ->assertSee('alt="Belanda"', false)->assertSee('aria-label="Negara tidak diketahui"', false)
      ->assertSee('<b class="tebakan">administrator</b>', false)->assertSee('class="ip satu terblokir"', false)->assertSee('>Diblokir</span>', false);
    $this->get('/threatwatch/blokir')->assertOk()->assertSee('alt="Belanda"', false);
  }

  public function test_perayap_asli_berlabel_dan_tidak_bisa_diblokir_manual(): void
  {
    [$bing, $palsu, $sewaan] = ['52.167.144.195', '36.85.8.8', '34.1.2.3'];
    $nama = [$bing => 'msnbot-52-167-144-195.search.msn.com', $palsu => 'msnbot-1.search.msn.com', $sewaan => '3.2.1.34.bc.googleusercontent.com'];
    $tanya = new \ArrayObject;
    $this->app->bind(BotResmi::class, fn () => new BotResmi(
      function ($ip) use ($nama, $tanya) {
        $tanya->append($ip);

        return $nama[$ip] ?? false;
      },
      fn ($n) => ['msnbot-52-167-144-195.search.msn.com' => [$bing], '3.2.1.34.bc.googleusercontent.com' => [$sewaan]][$n] ?? [],
    ));
    foreach ([$bing => 'bingbot/2.0', $palsu => 'bingbot/2.0', $sewaan => 'Googlebot/2.1', '36.85.8.9' => 'Chrome/143.0'] as $ip => $agen) {
      $this->dari($ip)->get('/tidak-ada', ['User-Agent' => "Mozilla/5.0 (compatible; $agen)"])->assertNotFound();
    }
    $this->dari(self::TAMU)->sebagaiAdmin();

    $isi = $this->get('/threatwatch/lalu-lintas')->assertOk()->assertSee('>Bing</span>', false)->assertDontSee('>Google</span>', false)->assertDontSee("data-blokir=\"$bing\"", false)->getContent();
    foreach ([$palsu, $sewaan, '36.85.8.9'] as $ip) {
      $this->assertStringContainsString("data-blokir=\"$ip\"", $isi);
    }
    $this->assertCount(3, $tanya, 'yang tidak mengaku perayap tidak diperiksa');
    $this->get('/threatwatch/lalu-lintas')->assertSee('>Bing</span>', false);
    $this->assertCount(3, $tanya, 'hasilnya diingat');

    $blokir = fn (string $ip) => $this->from('/threatwatch/blokir')->post('/threatwatch/blokir', ['ip' => $ip, 'lama' => 3600, 'alasan' => 'x']);
    $blokir($bing)->assertSessionHasErrors('ip');
    $this->get('/threatwatch/blokir')->assertSee('Ini perayap asli Bing');
    $this->artisan('threatwatch:block', ['ip' => $bing])->assertFailed();
    $this->assertNull(app(DaftarBlokir::class)->periksa($bing));
    $blokir($palsu)->assertSessionHasNoErrors();
    $blokir($sewaan)->assertSessionHasNoErrors();
    $this->assertSame([$palsu, $sewaan], Blokir::aktif()->orderBy('id')->pluck('ip')->all());
  }

  public function test_setiap_negara_punya_bendera(): void
  {
    $sumber = dirname(__DIR__) . '/resources';
    $negara = array_keys(require "$sumber/negara.php");
    $this->assertSame($negara, array_map(fn ($b) => basename($b, '.svg'), glob("$sumber/bendera/*.svg")));
    $this->assertCount(250, $negara, '249 negara ISO 3166-1 dan Kosovo');
  }

  public function test_font_dikirim_tanpa_session(): void
  {
    $r = $this->get('/threatwatch/font/roboto')->assertOk()->assertHeader('Content-Type', 'font/woff2');
    $this->assertStringContainsString('immutable', $r->headers->get('Cache-Control'));
    $this->assertSame([], $r->headers->getCookies());
    $this->get('/threatwatch/font/lain')->assertNotFound();
  }

  public function test_tombol_tema_ada_di_header_setiap_halaman(): void
  {
    $masuk = $this->get(TautanMasuk::alamat())->assertOk()->getContent();
    $this->assertSame(1, substr_count($masuk, '<button type="button" class="polos ganti-tema"'));
    $this->sebagaiAdmin();
    foreach (['', '/lalu-lintas', '/blokir', '/notifikasi', '/pengaturan'] as $halaman) {
      $isi = $this->get("/threatwatch$halaman")->assertOk()->getContent();
      $this->assertSame(1, substr_count($isi, '<button type="button" class="polos ganti-tema"'), $halaman);
      $this->assertMatchesRegularExpression('~<header class="kepala">(?:(?!</header>).)*data-ganti-tema~s', $isi, $halaman);
    }
  }

  public function test_hasil_tindakan_dan_galat_menjadi_toast(): void
  {
    $this->sebagaiAdmin();
    $kirim = fn (string $ip) => $this->from('/threatwatch/blokir')->followingRedirects()->post('/threatwatch/blokir', ['ip' => $ip, 'lama' => 3600, 'alasan' => 'x']);
    $kirim('36.85.1.3')->assertSee('class="toast baik" role="status"', false)->assertSee('36.85.1.3 diblokir selama 1 jam.');
    $kirim('127.0.0.1')->assertSee('class="toast buruk" role="alert"', false)->assertSee('IP lokal tidak bisa diblokir.');
  }

  public function test_kartu_di_halaman_blokir_punya_keterangan(): void
  {
    app(DaftarBlokir::class)->usulkan('36.85.1.9', 'Cari celah WordPress');
    $this->sebagaiAdmin();
    $this->get('/threatwatch/blokir')->assertSee('Belum diblokir, menunggu Anda')->assertSee('Sudah melewati batas di Pengaturan')
      ->assertSee('Tidak bisa membuka situs sampai waktunya habis')->assertSee('Tutup akses IP yang Anda curigai');
  }

  public function test_nomor_halaman_lalu_lintas(): void
  {
    foreach (range(1, 110) as $i) {
      Kunjungan::create(['waktu' => now(), 'ip' => '36.85.1.9', 'jaring' => '36.85.1.9', 'metode' => 'GET', 'alamat' => "/hilang-$i.", 'status' => 404, 'jenis' => 'tidak_ada']);
    }
    $this->sebagaiAdmin();
    $alamat = '/threatwatch/lalu-lintas?jenis=tidak_ada';
    $this->get($alamat)->assertSee('<b>1–50</b> dari <b>110</b>', false)->assertSee('/hilang-110.')->assertSee('/hilang-61.')->assertDontSee('/hilang-60.')->assertSee('data-langsung="', false)
      ->assertSee('jenis=tidak_ada&amp;halaman=2" rel="next"', false);
    $this->get("$alamat&halaman=3")->assertSee('<b>101–110</b> dari <b>110</b>', false)->assertSee('/hilang-1.')->assertDontSee('/hilang-11.')->assertDontSee('data-langsung="', false)->assertSee('Ke yang terbaru');
    $this->get("$alamat&halaman=99")->assertRedirect("$alamat&halaman=3");

    $this->get('/hilang-lagi');
    $baru = $this->getJson("$alamat&sejak=0")->json();
    $this->assertStringContainsString('dari <b>111</b>', $baru['nomor']);
    $this->assertStringNotContainsString('sejak', $baru['nomor'] . $baru['jenis']);
  }

  public function test_grafik_sidebar_menyebut_isi_setiap_jam(): void
  {
    config(['threatwatch.zona_waktu' => 'Asia/Makassar']);
    $this->travelTo(Carbon::parse('2026-03-02 10:20', 'Asia/Makassar'));
    foreach (['2026-03-01 23:59:59' => 'serangan', '2026-03-01 23:00:00' => 'tidak_ada', '2026-03-01 10:59:59' => 'serangan', '2026-03-02 10:05:00' => 'tidak_ada'] as $waktu => $jenis) {
      Kunjungan::create(['waktu' => Carbon::parse($waktu, 'Asia/Makassar')->utc(), 'ip' => '36.85.1.9', 'jaring' => '36.85.1.9', 'metode' => 'GET', 'alamat' => '/x', 'status' => 404, 'jenis' => $jenis]);
    }
    $this->sebagaiAdmin();
    $isi = preg_replace('~\s+~', ' ', $this->get('/threatwatch/pengaturan')->assertOk()->getContent());
    $this->assertStringContainsString('<b>23.00–00.00 WITA</b>2 kejadian<br><span>1 mencurigakan</span>', $isi);
    $this->assertStringContainsString('<b>10.00–11.00 WITA</b>2 kejadian<br><span>0 mencurigakan</span>', $isi, 'satu 404 dan login admin barusan');
    $this->assertStringContainsString('<b>11.00–12.00 WITA</b> Tidak ada kejadian', $isi, 'jam yang sama kemarin sudah lewat 24 jam');
    $this->assertSame(24, substr_count($isi, 'class="jam"'));
  }

  public function test_rincian_menyebut_batas_blokir_dan_tombolnya_blokir_lagi_setelah_dilepas(): void
  {
    $this->travelTo(Carbon::parse('2026-03-02 10:00', 'Asia/Makassar'));
    $daftar = app(DaftarBlokir::class);
    $daftar->blokir('36.85.1.9', 172800, 'Coba login nama terlarang: admin', 'login');
    $this->dari('36.85.1.9')->get('/')->assertForbidden();
    $this->dari(self::TAMU)->sebagaiAdmin();
    $lihat = fn () => $this->get('/threatwatch/lalu-lintas?tanggal=semua&jenis=diblokir')->assertOk();
    $lihat()->assertSee('Diblokir sampai 4 Mar 10.00 WITA')->assertDontSee('>Blokir lagi<', false);

    $this->travel(5)->minutes();
    $daftar->lepas('36.85.1.9', 'Budi');
    $lihat()->assertSee('Blokirnya sudah dilepas 10.05.00 WITA')->assertSee('>Blokir lagi<', false);
    $this->get('/threatwatch')->assertSee('>Blokir lagi<', false);

    $daftar->blokir('36.85.1.9', null, 'x', 'manual', 'Budi');
    $lihat()->assertSee('Diblokir permanen');
    $daftar->blokir('36.85.1.9', 60, 'x', 'manual', 'Budi');
    $this->travel(2)->minutes();
    $lihat()->assertSee('Blokirnya sudah habis 10.06.00 WITA')->assertSee('>Blokir lagi<', false);
  }

  public function test_lalu_lintas_disaring_dan_menyegar(): void
  {
    $this->get('/cari?q=ktp<script>');
    $this->get('/tidak-ada');
    $this->sebagaiAdmin();
    $this->get('/threatwatch/lalu-lintas?jenis=tidak_ada')->assertSee('/tidak-ada')->assertDontSee('q=ktp');
    $this->get('/threatwatch/lalu-lintas?cari=ktp')->assertSee('q=ktp')->assertDontSee('/tidak-ada');

    $tanda = fn (string $isi) => preg_match('/data-langsung="(\w+)"/', $this->get("/threatwatch/lalu-lintas$isi")->assertOk()->getContent(), $m) ? $m[1] : $this->fail('tidak langsung');
    $terakhir = $tanda('?jenis=tidak_ada');
    $this->assertSame(compact('terakhir'), $this->getJson("/threatwatch/lalu-lintas?jenis=tidak_ada&sejak=$terakhir")->assertOk()->json(), 'tidak ada yang berubah');
    $this->get('/tidak-ada-juga');
    $json = $this->getJson("/threatwatch/lalu-lintas?jenis=tidak_ada&sejak=$terakhir")->assertOk()->json();
    $this->assertSame($tanda('?jenis=tidak_ada'), $json['terakhir'], 'sama dengan yang dihitung halamannya');
    $this->assertStringContainsString('/tidak-ada-juga', $json['html']);
    $this->assertStringNotContainsString('q=ktp', $json['html']);
    $this->assertSame(2, $json['jumlah']);
  }

  public function test_keadaan_ip_di_baris_lama_ikut_diperbarui(): void
  {
    $this->sebagaiAdmin();
    foreach (['/.env', '/.git/config'] as $alamat) {
      Kunjungan::create(['waktu' => now(), 'ip' => '36.85.1.9', 'jaring' => '36.85.1.9', 'metode' => 'GET', 'alamat' => $alamat, 'status' => 404, 'jenis' => 'serangan']);
    }
    $langsung = fn (string $sejak) => $this->getJson("/threatwatch/lalu-lintas?jenis=serangan&sejak=$sejak")->assertOk()->json();
    $satu = $langsung('0');
    $this->assertSame([2, 0], [substr_count($satu['html'], '>Blokir<'), substr_count($satu['html'], 'cap diblokir')]);

    app(DaftarBlokir::class)->blokir('36.85.1.9', 3600, 'Cari berkas rahasia');
    $dua = $langsung($satu['terakhir']);
    $this->assertSame([0, 2], [substr_count($dua['html'], '>Blokir<'), substr_count($dua['html'], 'cap diblokir')], 'tanpa catatan baru pun barisnya berubah');
    $this->assertArrayNotHasKey('html', $langsung($dua['terakhir']));

    app(DaftarBlokir::class)->lepas('36.85.1.9', 'Budi');
    $this->assertSame(2, substr_count($langsung($dua['terakhir'])['html'], '>Blokir lagi<'));
  }

  public function test_jumlah_di_tombol_jenis_lalu_lintas(): void
  {
    $this->sebagaiAdmin();
    Kunjungan::query()->delete();
    foreach (['serangan' => 3, 'login_gagal' => 2, 'tidak_ada' => 1200] as $jenis => $banyak) {
      Kunjungan::insert(array_fill(0, $banyak, ['waktu' => now(), 'ip' => '36.85.1.9', 'jaring' => '36.85.1.9', 'metode' => 'GET', 'alamat' => "/$jenis", 'status' => $jenis === 'login_gagal' ? 422 : 404, 'jenis' => $jenis]));
    }
    Kunjungan::insert(['waktu' => now()->subDays(2), 'ip' => '36.85.1.9', 'jaring' => '36.85.1.9', 'metode' => 'GET', 'alamat' => '/lama', 'status' => 404, 'jenis' => 'serangan']);
    $jumlah = function (string $isi) {
      preg_match('~<nav class="saring".*?</nav>~s', $this->get("/threatwatch/lalu-lintas$isi")->assertOk()->getContent(), $m);

      return preg_match_all('~</svg>([^<]+) <small>([\d.]+)</small>~', $m[0], $m) ? array_combine(array_map(trim(...), $m[1]), $m[2]) : [];
    };

    $semua = ['Semua' => '1.205', 'Serangan' => '3', 'Login gagal' => '2', 'Login berhasil' => '0', 'Tidak ditemukan' => '1.200', 'Diblokir' => '0', 'Beruntun' => '0'];
    $this->assertSame($semua, $jumlah(''));
    $this->assertSame($semua, $jumlah('?jenis=serangan'), 'memilih satu jenis tidak mengubah angka yang lain');
    $this->assertSame(array_replace($semua, ['Semua' => '1.206', 'Serangan' => '4']), $jumlah('?tanggal=semua'));
    $this->assertSame(array_replace($semua, ['Semua' => '2', 'Serangan' => '0', 'Tidak ditemukan' => '0']), $jumlah('?status=422'), 'mengikuti saringan yang lain');
  }

  public function test_urutan_negara_di_ringkasan(): void
  {
    $this->sebagaiAdmin();
    Kunjungan::query()->delete();
    $isi = fn (?string $negara, string $jenis, string $ip, int $hari = 0) => ['waktu' => now()->subDays($hari), 'ip' => $ip, 'jaring' => $ip, 'negara' => $negara, 'metode' => 'GET', 'alamat' => '/', 'status' => 404, 'jenis' => $jenis];
    $lihat = function () {
      preg_match('~<section class="kartu" data-angka="negara">.*?</section>~s', $this->get('/threatwatch')->assertOk()->getContent(), $m);

      return $m[0];
    };
    $this->assertStringContainsString('Belum ada serangan', $lihat());
    Kunjungan::insert([$isi(null, 'serangan', '36.85.1.1')]);
    $this->assertStringContainsString('Negaranya tidak diketahui', $lihat());

    Kunjungan::insert([
      $isi('NL', 'serangan', '45.1.1.1'), $isi('NL', 'login_gagal', '45.1.1.1'), $isi('NL', 'diblokir', '45.1.1.2'),
      $isi('ID', 'serangan', '36.85.1.2'), $isi('ID', 'serangan', '36.85.1.3'),
      ...array_fill(0, 9, $isi('US', 'tidak_ada', '8.1.1.1')), ...array_fill(0, 9, $isi('SG', 'serangan', '8.1.1.2', 8)),
    ]);
    preg_match_all('~<span class="satu">([^<]+)</span><b>(\d+)</b><small class="redup">(\d+) IP</small><i style="--isi:([\d.]+)%~', $lihat(), $m, PREG_SET_ORDER);
    $this->assertSame([['Belanda', '3', '2', '100'], ['Indonesia', '2', '2', '66.7'], ['Tidak diketahui', '1', '1', '33.3']], array_map(fn ($b) => array_slice($b, 1), $m), '404 dan yang lebih lama dari 7 hari tidak dihitung');

    Kunjungan::insert(array_map(fn ($kode) => $isi($kode, 'serangan', '9.1.1.1'), ['BR', 'CN', 'DE', 'FR', 'GB', 'IN', 'JP', 'RU', 'VN']));
    $penuh = $lihat();
    $this->assertSame(10, substr_count($penuh, '<li>'));
    $this->assertStringContainsString('2 negara lain: 2 kali.', $penuh);
  }

  public function test_lalu_lintas_disaring_menurut_status_dan_keadaan_ip(): void
  {
    $ip = ['anda' => self::TAMU, 'diblokir' => '36.85.2.1', 'pernah' => '36.85.2.2', 'belum' => '36.85.2.3', 'perayap' => '52.167.144.195', 'palsu' => '36.85.2.4', 'usulan' => '36.85.2.5', 'habis' => '36.85.2.6'];
    $this->app->bind(BotResmi::class, fn () => new BotResmi(fn ($i) => $i === $ip['perayap'] ? 'msnbot-1.search.msn.com' : false, fn () => [$ip['perayap']]));
    $this->sebagaiAdmin();
    Kunjungan::query()->delete();
    foreach ($ip as $nama => $i) {
      Kunjungan::create(['waktu' => now(), 'jenis' => 'tidak_ada', 'ip' => $i, 'jaring' => $i, 'metode' => 'GET', 'alamat' => "/milik-$nama", 'status' => $nama === 'palsu' ? 403 : 404, 'agen' => in_array($nama, ['perayap', 'palsu'], true) ? 'bingbot/2.0' : 'Chrome']);
    }
    $daftar = app(DaftarBlokir::class);
    $daftar->blokir($ip['pernah'], null, 'x', 'manual', 'Budi');
    $daftar->lepas($ip['pernah'], 'Budi');
    $daftar->blokir($ip['habis'], 60, 'x', 'manual', 'Budi');
    $daftar->usulkan($ip['usulan'], 'x');
    $this->travel(2)->minutes();
    $daftar->blokir($ip['diblokir'], null, 'x', 'manual', 'Budi');

    $tampil = function (string $saring) {
      preg_match_all('~/milik-(\w+)</div>~', $this->get("/threatwatch/lalu-lintas?tanggal=semua&$saring")->assertOk()->getContent(), $m);
      sort($m[1]);

      return $m[1];
    };
    // Tiap baris masuk tepat satu keadaan, sama dengan label yang tampil di barisnya.
    $this->assertSame(['diblokir'], $tampil('keadaan=diblokir'));
    $this->assertSame(['anda'], $tampil('keadaan=anda'));
    $this->assertSame(['perayap'], $tampil('keadaan=perayap'));
    $this->assertSame(['habis', 'pernah'], $tampil('keadaan=pernah'));
    $this->assertSame(['belum', 'palsu', 'usulan'], $tampil('keadaan=belum'));
    foreach (['diblokir' => '>Diblokir</span>', 'anda' => '>Anda</span>', 'perayap' => '>Bing</span>', 'pernah' => '>Blokir lagi</button>', 'belum' => '>Blokir</button>'] as $keadaan => $label) {
      $isi = Str::betweenFirst($this->get("/threatwatch/lalu-lintas?tanggal=semua&keadaan=$keadaan")->getContent(), '<tbody', '</tbody>');
      $this->assertSame(substr_count($isi, '<td class="s-aksi">'), substr_count($isi, $label), $keadaan);
    }

    $this->assertSame(['palsu'], $tampil('status=403'));
    $this->assertSame([], $tampil('status=403&keadaan=diblokir'));
    $isi = $this->get('/threatwatch/lalu-lintas?tanggal=semua&status=403&cari=milik')->assertSee('Reset filter')
      ->assertSee('<option value="403" data-ket="Forbidden" selected>403</option>', false)->assertSee('<option value="404" data-ket="Not Found" >404</option>', false)
      ->assertSee('<input type="hidden" name="status" value="403">', false)->getContent();
    $this->assertStringNotContainsString('<option value="200"', $isi, 'hanya status yang memang ada');
    $this->assertMatchesRegularExpression('~href="[^"]*jenis=serangan[^"]*status=403[^"]*"~', $isi, 'ganti jenis tidak melepas saringan lain');
    $json = json_decode($this->get('/threatwatch/lalu-lintas/unduh?tanggal=semua&keadaan=belum&status=404')->assertHeader('Content-Disposition', 'attachment; filename="threatwatch-404-belum-semua.json"')->getContent(), true);
    $this->assertSame([2, '404', 'belum'], [$json['jumlah']['cocok'], $json['saringan']['status'], $json['saringan']['keadaan']]);
    $this->assertSame(['/milik-palsu'], array_values(array_unique(preg_match_all('~/milik-\w+~', $this->getJson('/threatwatch/lalu-lintas?tanggal=semua&status=403&sejak=0')->json('html'), $m) ? $m[0] : [])));
    $this->getJson('/threatwatch/lalu-lintas?status=99')->assertUnprocessable();
    $this->getJson('/threatwatch/lalu-lintas?keadaan=lain')->assertUnprocessable();
  }

  public function test_lalu_lintas_hari_ini_kecuali_tanggalnya_dipilih(): void
  {
    config(['threatwatch.zona_waktu' => 'Asia/Makassar']);
    $this->travelTo(Carbon::parse('2026-12-26 10:00', 'Asia/Makassar'));
    foreach (['/hari-ini' => '2026-12-26 00:00:05', '/kemarin' => '2026-12-25 23:59:55', '/minggu-lalu' => '2026-12-20 08:00:00'] as $alamat => $waktu) {
      Kunjungan::create(['waktu' => Carbon::parse($waktu, 'Asia/Makassar')->utc(), 'ip' => '36.85.1.9', 'jaring' => '36.85.1.9', 'metode' => 'GET', 'alamat' => $alamat, 'status' => 200]);
    }
    $this->sebagaiAdmin();

    foreach ([
      '' => ['/hari-ini'], 'tanggal=2026-12-25' => ['/kemarin'], 'tanggal=2026-12-25..2026-12-26' => ['/hari-ini', '/kemarin'],
      'tanggal=2026-12-26..2026-12-25' => ['/hari-ini', '/kemarin'], 'tanggal=semua' => ['/hari-ini', '/kemarin', '/minggu-lalu'],
      'tanggal=2026-02-31' => ['/hari-ini'],
    ] as $tanggal => $tampak) {
      $isi = $this->get("/threatwatch/lalu-lintas?$tanggal")->assertOk()->getContent();
      preg_match_all('~</span> (/(?:hari-ini|kemarin|minggu-lalu))</div>~', $isi, $ada);
      $this->assertEqualsCanonicalizing($tampak, $ada[1], $tanggal);
      $this->assertSame(in_array('/hari-ini', $tampak, true), str_contains($isi, ' data-langsung="'), 'hanya menyegar bila hari ini ikut dipilih');
    }

    $this->get('/threatwatch/lalu-lintas')->assertSee('00.00.05 WITA')->assertSee('Hari ini');
    $this->get('/threatwatch/lalu-lintas?tanggal=2026-12-25')->assertSee('25 Des 23.59 WITA')->assertSee('Kemarin');
    $this->get('/threatwatch/lalu-lintas?tanggal=2026-12-22')->assertSee('Tidak ada catatan')->assertSee('tanggal=semua', false);
  }

  public function test_lalu_lintas_diunduh_sebagai_json(): void
  {
    $this->getJson('/threatwatch/lalu-lintas/unduh')->assertNotFound();
    Kunjungan::query()->delete();
    app(Telegram::class)->simpan(['token' => '123456789:' . 'CONTOH-BUKAN-TOKEN-ASLI-UNTUK-TES-01', 'tujuan' => '-1001234567890', 'jenis' => []]);
    app(DaftarBlokir::class)->blokir('36.85.9.9', null, 'Cari webshell (cache.php, dll)');
    app(DaftarBlokir::class)->usulkan('36.85.9.11', 'Banyak 404, pemindai otomatis');
    $this->get('/wp-login.php', ['CF-IPCountry' => 'ID', 'User-Agent' => "Uji \"agen\" \xff é"])->assertNotFound();
    $this->get('/wp-login.php?ke=2');
    $this->get('/tidak-ada')->assertNotFound();
    Kunjungan::orderBy('id')->first()->update(['waktu' => now()->subDays(3)]);

    $this->sebagaiAdmin();
    $this->get('/threatwatch/lalu-lintas?jenis=serangan&tanggal=semua')->assertOk()
      ->assertSee('href="' . e(route('threatwatch.lalu-lintas.unduh', ['jenis' => 'serangan', 'tanggal' => 'semua'])) . '" data-banyak="0">Semua catatan', false)
      ->assertSee('data-banyak="50" hidden', false)->assertSee('max="2"', false);

    $unduh = fn (string $saring) => $this->get("/threatwatch/lalu-lintas/unduh?$saring")->assertOk()->assertHeader('Content-Type', 'application/json; charset=UTF-8');
    $isi = json_decode($unduh('jenis=serangan&tanggal=semua')->assertHeader('Content-Disposition', 'attachment; filename="threatwatch-serangan-semua.json"')->getContent(), true, flags: JSON_THROW_ON_ERROR);
    $this->assertSame(['cocok' => 2, 'disertakan' => 2], $isi['jumlah']);
    $this->assertSame([['serangan' => 2], ['Cari celah WordPress' => 2]], [$isi['per_jenis'], $isi['per_aturan']]);
    $this->assertSame([self::TAMU, 'ID', 2], [$isi['per_ip'][0]['ip'], $isi['per_ip'][0]['negara'], $isi['per_ip'][0]['kali']]);
    $this->assertSame(['/wp-login.php?ke=2', '/wp-login.php'], array_column($isi['kunjungan'], 'alamat'), 'yang terbaru di atas');
    $this->assertStringEndsWith('+08:00', $isi['kunjungan'][0]['waktu']);
    $this->assertArrayNotHasKey('pengguna', $isi['kunjungan'][0]);
    $this->assertSame([['36.85.9.9', 'permanen'], '36.85.9.11'], [[$isi['sedang_diblokir'][0]['ip'], $isi['sedang_diblokir'][0]['sampai']], $isi['usulan_blokir'][0]['ip']]);
    $this->assertSame('pantau', $isi['aturan_berlaku']['mode']);

    $hariIni = $unduh('')->getContent();
    $this->assertCount(3, json_decode($hariIni, true)['kunjungan'], 'hari ini: satu serangan, satu 404, dan login ke dasbor');
    $this->assertStringNotContainsString('telegram', $hariIni);
    $this->assertStringNotContainsString(basename(TautanMasuk::alamat()), $hariIni, 'link login disamarkan');
    $this->assertSame([], json_decode($unduh('cari=tidak-cocok')->getContent(), true)['kunjungan']);
    $this->get('/threatwatch/lalu-lintas?cari=tidak-cocok')->assertDontSee('Unduh JSON');
    $reset = 'href="' . route('threatwatch.lalu-lintas') . '"><svg';
    $this->get('/threatwatch/lalu-lintas')->assertDontSee('Reset filter');
    foreach (['cari=tidak-cocok', 'jenis=serangan', 'tanggal=semua'] as $saring) {
      $this->get("/threatwatch/lalu-lintas?$saring")->assertSee('Reset filter')->assertSee($reset, false);
    }

    Kunjungan::query()->delete();
    Kunjungan::insert(array_map(fn ($n) => ['waktu' => now()->subSeconds(120 - $n), 'jenis' => 'tidak_ada', 'ip' => self::TAMU, 'jaring' => self::TAMU, 'metode' => 'GET', 'alamat' => "/hilang-$n", 'status' => 404], range(1, 120)));
    $isi = json_decode($unduh('jenis=tidak_ada&banyak=50')->assertHeader('Content-Disposition', 'attachment; filename="threatwatch-tidak_ada-' . now(config('threatwatch.zona_waktu'))->toDateString() . '-50-terbaru.json"')->getContent(), true);
    $this->assertSame([['cocok' => 120, 'disertakan' => 50], ['tidak_ada' => 120], 50], [$isi['jumlah'], $isi['per_jenis'], count($isi['kunjungan'])]);
    $this->assertSame(['/hilang-120', '/hilang-71'], [$isi['kunjungan'][0]['alamat'], $isi['kunjungan'][49]['alamat']], 'yang terbaru');
    $this->assertSame([100, 7, 120, 120], array_map(fn ($banyak) => count(json_decode($unduh("jenis=tidak_ada&banyak=$banyak")->getContent(), true)['kunjungan']), ['100', '7', '120', '']));
    foreach (['0', '-5', 'abc', '1.5', '121', '200'] as $salah) {
      $this->getJson("/threatwatch/lalu-lintas/unduh?banyak=$salah")->assertUnprocessable();
    }
    $this->from('/threatwatch/lalu-lintas')->get('/threatwatch/lalu-lintas/unduh?jenis=tidak_ada&banyak=121')->assertRedirect('/threatwatch/lalu-lintas')->assertSessionHasErrors(['banyak' => 'Yang cocok hanya 120 catatan, jadi tidak bisa mengunduh lebih dari itu.']);
    $this->assertSame(120, $this->getJson('/threatwatch/lalu-lintas?jenis=tidak_ada&sejak=0')->json('jumlah'));
    $this->get('/threatwatch/lalu-lintas?jenis=tidak_ada')->assertSee('max="120"', false)->assertSee('data-banyak="100">', false)->assertSee('data-banyak="200" hidden', false)->assertSee('<input type="hidden" name="jenis" value="tidak_ada">', false);
  }

  public function test_waktu_memakai_singkatan_zonanya(): void
  {
    $this->travelTo(Carbon::parse('2026-12-26 03:04:05', 'UTC'));
    foreach (['Asia/Jakarta' => '10.04.05 WIB', 'Asia/Makassar' => '11.04.05 WITA', 'Asia/Jayapura' => '12.04.05 WIT'] as $zona => $tulisan) {
      config(['threatwatch.zona_waktu' => $zona]);
      $this->assertSame($tulisan, Tampilan::waktu(now()));
    }
  }

  public function test_daftar_status_code_lengkap(): void
  {
    $status = Tampilan::status();
    $this->assertSame([], array_diff(array_keys(\Symfony\Component\HttpFoundation\Response::$statusTexts), array_keys($status)));
    $this->get('/tidak-ada');
    $this->sebagaiAdmin();
    $r = $this->get('/threatwatch/lalu-lintas')->assertSee('data-status="404" title="Not Found"', false);
    $this->assertSame(count($status), substr_count($r->getContent(), '<div data-kode="'));
  }

  public function test_admin_boleh_mencari_pola_serangan_dan_tidak_ditawari_memblokir_dirinya(): void
  {
    $this->lindungi(['serangan' => 1]);
    $this->sebagaiAdmin();
    $this->get('/cari');
    $this->get('/threatwatch/lalu-lintas?cari=' . urlencode("' OR '1'='1"))->assertOk();
    $this->get('/threatwatch/lalu-lintas')->assertOk()->assertSee('>Anda<', false)->assertDontSee('data-blokir="' . self::TAMU . '"', false);
    $this->assertSame(0, Blokir::count());
  }

  public function test_blokir_permanen_dan_lepas_dari_dasbor(): void
  {
    $this->sebagaiAdmin();
    $this->post('/threatwatch/blokir', ['ip' => '36.85.1.3', 'lama' => 3600, 'alasan' => 'Tebak password login'])->assertSessionHasNoErrors();
    $b = Blokir::sole();
    $this->assertSame(['manual', 'threatwatch'], [$b->sumber, $b->oleh]);

    $this->post("/threatwatch/blokir/{$b->id}/permanen")->assertSessionHasNoErrors();
    $b = Blokir::aktif()->sole();
    $this->assertNull($b->sampai);

    $this->post("/threatwatch/blokir/{$b->id}/lepas");
    $this->assertSame(0, Blokir::aktif()->count());
    $this->assertFileDoesNotExist($this->berkasBlokir('36.85.1.3'));

    $this->post('/threatwatch/blokir', ['ip' => self::TAMU, 'lama' => 0, 'alasan' => 'x'])->assertSessionHasErrors('ip');
    $this->post('/threatwatch/blokir', ['ip' => '127.0.0.1', 'lama' => 0, 'alasan' => 'x'])->assertSessionHasErrors('ip');
  }

  public function test_tindakan_massal_di_halaman_blokir(): void
  {
    // Semua baris di halaman ini sudah diperiksa waktu dicatat; pemeriksaan DNS untuk puluhan IP bisa bermenit-menit.
    $this->app->bind(BotResmi::class, fn () => new BotResmi(fn () => $this->fail('tidak perlu memeriksa DNS lagi'), fn () => []));
    $daftar = app(DaftarBlokir::class);
    foreach (['36.85.1.3', '36.85.1.4', '2404:c0:1:2::1'] as $ip) {
      $daftar->blokir($ip, 3600, 'Cari webshell');
    }
    $daftar->blokir('36.85.1.5', null, 'x');
    foreach (['36.85.2.1', '36.85.2.2', '36.85.2.3', self::TAMU] as $ip) {
      $daftar->usulkan($ip, 'Cari celah WordPress');
    }
    $this->sebagaiAdmin();
    $id = fn (string ...$ip) => Blokir::whereIn('ip', $ip)->whereNull('dilepas_pada')->pluck('id')->all();
    $kirim = fn (string $tindakan, array $id, array $lain = []) => $this->from('/threatwatch/blokir')->followingRedirects()->post('/threatwatch/blokir/massal', compact('tindakan', 'id') + $lain)->assertOk();

    $tetap = $id('36.85.1.5');
    $kirim('permanen', $id('36.85.1.3', '2404:c0:1:2::1', '36.85.1.5'))->assertSee('2 IP diblokir permanen.')->assertDontSee('<b>Belum berhasil</b>', false);
    $this->assertSame(['36.85.1.5', '36.85.1.3', '2404:c0:1:2::1'], Blokir::aktif()->whereNull('sampai')->orderBy('id')->pluck('ip')->all());
    $this->assertSame($tetap, $id('36.85.1.5'), 'yang sudah permanen tidak dicatat ulang');
    $this->assertSame(['Cari webshell', 'manual', 'threatwatch'], array_values(Blokir::aktif()->where('ip', '36.85.1.3')->sole()->only('alasan', 'sumber', 'oleh')));

    $kirim('abaikan', [...$id('36.85.2.1'), ...$id('36.85.1.3')])->assertSee('1 usulan diabaikan.');
    $this->assertFileExists($this->berkasBlokir('36.85.1.3'), 'tindakan untuk usulan tidak menyentuh yang diblokir');
    $kirim('lepas', $id('36.85.2.2'))->assertSee('Tidak ada yang berubah');
    $this->assertCount(1, $id('36.85.2.2'), 'dan sebaliknya');

    $kirim('blokir', $id('36.85.2.2', '36.85.2.3', self::TAMU), ['lama' => 172800])
      ->assertSee('2 IP diblokir selama 2 hari.')->assertSee(self::TAMU . ': Itu IP yang sedang Anda pakai.');
    $this->assertEqualsWithDelta(172800, now()->diffInSeconds(Blokir::aktif()->where('ip', '36.85.2.2')->sole()->sampai), 5);
    $this->assertFileDoesNotExist($this->berkasBlokir(self::TAMU));

    $semua = Blokir::aktif()->pluck('id')->all();
    $kirim('lepas', $semua)->assertSee('Blokir 6 IP dilepas.');
    $this->assertSame(0, Blokir::aktif()->count());
    $this->assertFileDoesNotExist($this->berkasBlokir('2404:c0:1:2::1'));
    $kirim('lepas', $semua)->assertSee('Tidak ada yang berubah');

    $kirim('lepas', [])->assertSee('Belum ada IP yang dipilih.');
    $kirim('lepas', range(1, 501))->assertSee('Paling banyak 500 IP sekali jalan.');
    foreach ([['tindakan' => 'hapus', 'id' => [1]], ['tindakan' => 'blokir', 'id' => [1]], ['tindakan' => 'blokir', 'id' => [1], 'lama' => 5], ['tindakan' => 'lepas', 'id' => ['x']]] as $salah) {
      $this->post('/threatwatch/blokir/massal', $salah)->assertSessionHasErrors();
    }
  }

  /** Seratus dua puluh IP: 60 otomatis, 40 login, 20 manual yang permanen. */
  private function blokirBanyak(int $banyak = 120): void
  {
    Blokir::insert(array_map(fn ($n) => [
      'ip' => $ip = '45.' . intdiv($n, 200) . '.7.' . $n % 200, 'jaring' => $ip, 'dibuat_pada' => now(), 'usulan' => false,
      ...match (true) {
        $n % 6 < 3 => ['alasan' => 'Cari celah WordPress', 'sumber' => 'otomatis', 'sampai' => now()->addDays(2), 'oleh' => null],
        $n % 6 < 5 => ['alasan' => 'Salah sandi 6 kali dalam 1 jam', 'sumber' => 'login', 'sampai' => now()->addHour(), 'oleh' => null],
        default => ['alasan' => 'Catatan 100%', 'sumber' => 'manual', 'sampai' => null, 'oleh' => 'Budi'],
      },
    ], range(0, $banyak - 1)));
    foreach (Blokir::pluck('ip') as $ip) {
      \Illuminate\Support\Facades\File::ensureDirectoryExists(dirname($this->berkasBlokir($ip)));
      touch($this->berkasBlokir($ip));
    }
  }

  public function test_daftar_blokir_berhalaman_disaring_dan_dicari(): void
  {
    $this->sebagaiAdmin();
    $this->blokirBanyak();
    $lihat = fn (string $isi = '') => $this->get("/threatwatch/blokir$isi")->assertOk();
    $ip = fn ($jawab) => preg_match_all('/form="tw-massal-aktif" data-pilih="([^"]+)"/', $jawab->getContent(), $m) ? $m[1] : [];

    $satu = $lihat()->assertSee('Menampilkan <b>1–50</b> dari <b>120</b> IP', false)->assertSee('Pilih semua 120 IP')->assertSee('data-permanen="20"', false)->assertSee('rel="next"', false);
    $this->assertCount(50, $ip($satu));
    $this->assertSame('45.0.7.119', $ip($satu)[0], 'yang terbaru di atas');
    $tiga = $lihat('?halaman=3')->assertSee('Menampilkan <b>101–120</b>', false);
    $this->assertCount(20, $ip($tiga));
    $this->assertSame([], array_intersect($ip($satu), $ip($tiga)));

    foreach (['otomatis' => 60, 'login' => 40, 'manual' => 20, 'permanen' => 20] as $asal => $jumlah) {
      $isi = $lihat("?asal=$asal");
      $jumlah > 50 ? $isi->assertSee("dari <b>$jumlah</b> IP", false)->assertSee("Pilih semua $jumlah IP") : $isi->assertDontSee('data-cocok=', false);
      $isi->assertSee('Semua <small>120</small>', false); // angka di tombolnya tetap jumlah semuanya
    }
    $this->assertCount(20, $ip($lihat('?cari=CATATAN')));
    $this->assertSame(['45.0.7.117'], $ip($lihat('?cari=7.117')));
    $this->assertCount(20, $ip($lihat('?cari=budi')));
    $lihat('?asal=login&cari=wordpress')->assertSee('Tidak ada yang cocok')->assertDontSee('id="tw-massal-aktif"', false)->assertSee(e(route('threatwatch.blokir', ['asal' => 'manual', 'cari' => 'wordpress'])), false);
    $lihat('?asal=manual&cari=budi&halaman=1')->assertSee('<input type="hidden" name="asal" value="manual">', false)->assertSee('name="cari" value="budi"', false);

    app(DaftarBlokir::class)->blokir('2404:c0:1:2::1', 3600, 'x');
    $this->assertSame(['2404:c0:1:2::/64'], $ip($lihat('?cari=' . urlencode('2404:c0:1:2::/64'))));
    Kunjungan::insert(['waktu' => now(), 'jenis' => 'serangan', 'ip' => '45.0.7.3', 'jaring' => '45.0.7.3', 'negara' => 'NL', 'metode' => 'GET', 'alamat' => '/', 'status' => 404]);
    $this->assertSame(['45.0.7.3'], $ip($lihat('?cari=belanda')));

    $this->get('/threatwatch/blokir?asal=lain')->assertSessionHasErrors('asal');
    $this->get('/threatwatch/blokir?halaman=99&asal=otomatis')->assertRedirect(route('threatwatch.blokir', ['asal' => 'otomatis', 'halaman' => 2]));
  }

  public function test_halaman_blokir_yang_habis_dilepas_kembali_ke_halaman_terakhir(): void
  {
    $this->sebagaiAdmin();
    $this->blokirBanyak(51);
    $akhir = Blokir::orderBy('id')->first();
    $this->from('/threatwatch/blokir?halaman=2')->followingRedirects()->post("/threatwatch/blokir/{$akhir->id}/lepas")
      ->assertOk()->assertSee("Blokir {$akhir->ip} dilepas.")->assertSee('Menampilkan <b>1–50</b> dari <b>50</b> IP', false);
    $this->get('/threatwatch/blokir')->assertDontSee('data-cocok=', false)->assertDontSee('rel="next"', false);
  }

  public function test_pilih_semua_yang_cocok_dengan_saringannya(): void
  {
    $this->sebagaiAdmin();
    $this->blokirBanyak();
    $terbaru = Blokir::max('id');
    app(DaftarBlokir::class)->blokir('36.85.7.7', 3600, 'Cari celah WordPress');
    $kirim = fn (array $isi) => $this->from('/threatwatch/blokir')->followingRedirects()->post('/threatwatch/blokir/massal', $isi + ['semua' => 1, 'terbaru' => $terbaru])->assertOk();

    $kirim(['tindakan' => 'permanen', 'asal' => 'login', 'cari' => ''])->assertSee('40 IP diblokir permanen.');
    $kirim(['tindakan' => 'permanen', 'asal' => 'permanen'])->assertSee('Tidak ada yang berubah');
    $kirim(['tindakan' => 'lepas', 'asal' => 'otomatis', 'cari' => 'wordpress', 'id' => [$terbaru]])->assertSee('Blokir 60 IP dilepas.');
    $this->assertTrue(Blokir::aktif()->where('ip', '36.85.7.7')->exists(), 'yang diblokir setelah halamannya dibuka tidak ikut');
    $this->assertSame(61, Blokir::aktif()->count(), 'yang dicentang tidak dipakai, dan yang tidak cocok tidak tersentuh');

    $this->post('/threatwatch/blokir/massal', ['tindakan' => 'lepas', 'semua' => 1])->assertSessionHasErrors('terbaru');
    $this->post('/threatwatch/blokir/massal', ['tindakan' => 'lepas', 'semua' => 1, 'terbaru' => 9, 'asal' => 'lain'])->assertSessionHasErrors('asal');
    $kirim(['tindakan' => 'lepas', 'semua' => 0])->assertSee('Tidak ada yang berubah');
  }

  public function test_pilih_semua_dibatasi_lima_ratus(): void
  {
    $this->sebagaiAdmin();
    $this->blokirBanyak(530);
    $this->get('/threatwatch/blokir')->assertSee('Pilih 500 IP terbaru')->assertSee('dari <b>530</b> IP', false);
    $this->from('/threatwatch/blokir')->followingRedirects()->post('/threatwatch/blokir/massal', ['tindakan' => 'lepas', 'semua' => 1, 'terbaru' => Blokir::max('id')])->assertSee('Blokir 500 IP dilepas.');
    $this->assertSame(range(1, 30), Blokir::aktif()->orderBy('id')->pluck('id')->all(), 'yang tersisa yang paling lama');
  }

  /** Catatan login gagal: $ip => berapa kali. */
  private function catatGagal(array $ip, array $lain = []): void
  {
    foreach ($ip as $alamat => $kali) {
      Kunjungan::insert(array_fill(0, $kali, $lain + ['waktu' => now(), 'jenis' => 'login_gagal', 'ip' => $alamat, 'jaring' => AlamatIp::jaring($alamat), 'metode' => 'POST',
        'alamat' => '/login', 'status' => 200, 'aturan' => 'Sandi salah', 'agen' => 'Chrome/131.0', 'pengguna' => 'budi@contoh.go.id']));
    }
  }

  public function test_blokir_massal_dari_log_keamanan(): void
  {
    // Hanya yang mengaku perayap yang diperiksa lewat DNS; pemeriksaan untuk ratusan IP bisa bermenit-menit.
    $dns = [];
    $nama = function (string $ip) use (&$dns) {
      $dns[] = $ip;

      return $ip === '66.249.66.1' ? 'crawl-1.googlebot.com' : false;
    };
    $this->app->bind(BotResmi::class, fn () => new BotResmi($nama, fn () => ['66.249.66.1']));
    $this->sebagaiAdmin();
    Kunjungan::query()->delete();
    $this->catatGagal(['45.1.1.1' => 2, '45.1.1.2' => 1, '2404:c0:1:2::1' => 1, '2404:c0:1:2::9' => 1, '45.1.1.3' => 1, '45.1.1.4' => 1, self::TAMU => 1]);
    $this->catatGagal(['45.1.1.2' => 1], ['jenis' => 'serangan', 'aturan' => 'Cari celah WordPress']);
    $this->catatGagal(['45.1.1.3' => 1], ['jenis' => 'login_berhasil', 'aturan' => null]);
    $this->catatGagal(['66.249.66.1' => 1, '45.1.1.5' => 1], ['jenis' => 'tidak_ada', 'agen' => 'Googlebot/2.1']);
    app(DaftarBlokir::class)->blokir('45.1.1.4', 3600, 'x');

    // Yang diblokir, Anda, perayap asli, dan yang pernah berhasil login tidak punya kotak centang.
    $isi = $this->get('/threatwatch/lalu-lintas')->assertOk()->assertSee('data-pilih-semua', false)->assertDontSee('data-cocok=', false)->getContent();
    preg_match_all('/value="(\d+)" form="tw-massal-log" data-pilih="([^"]+)"/', $isi, $m);
    $this->assertSame(['45.1.1.5' => 1, '45.1.1.2' => 2, '2404:c0:1:2::/64' => 2, '45.1.1.1' => 2], array_count_values($m[2]));

    $dns = [];
    $kirim = fn (array $isi) => $this->from('/threatwatch/lalu-lintas')->followingRedirects()->post('/threatwatch/lalu-lintas/blokir', $isi)->assertOk();
    $kirim(['id' => Kunjungan::pluck('id')->all(), 'lama' => 172800])->assertSee('4 IP diblokir selama 2 hari.')->assertSee('66.249.66.1: Ini perayap asli Google');
    $this->assertEqualsCanonicalizing(['66.249.66.1', '45.1.1.5'], $dns, 'yang lain tidak diperiksa');
    $baru = Blokir::aktif()->where('ip', '!=', '45.1.1.4')->orderBy('id')->get();
    $this->assertSame([
      '45.1.1.1' => 'Tebak password login', '2404:c0:1:2::9' => 'Tebak password login', '45.1.1.2' => 'Cari celah WordPress', '45.1.1.5' => 'Banyak 404, pemindai otomatis',
    ], $baru->pluck('alasan', 'ip')->all(), 'satu blokir per IP, alasannya dari catatan terbarunya');
    $this->assertSame([['manual', 'threatwatch']], $baru->map(fn ($b) => [$b->sumber, $b->oleh])->unique()->values()->all());
    $this->assertEqualsWithDelta(172800, now()->diffInSeconds($baru[0]->sampai), 5);
    $this->assertFileExists($this->berkasBlokir('45.1.1.1'));
    foreach (['45.1.1.3', self::TAMU, '66.249.66.1'] as $aman) {
      $this->assertFileDoesNotExist($this->berkasBlokir($aman));
    }
    $this->assertSame('x', Blokir::aktif()->where('ip', '45.1.1.4')->sole()->alasan, 'yang sedang diblokir tidak diganti');

    $kirim(['id' => $m[1], 'lama' => 0])->assertSee('Tidak ada yang berubah');
    $kirim(['lama' => 0])->assertSee('Belum ada IP yang dipilih.');
    $this->catatGagal(['45.1.1.6' => 1]);
    $kirim(['id' => [Kunjungan::max('id')], 'lama' => 0])->assertSee('1 IP diblokir permanen.');
    foreach ([['id' => [1]], ['id' => [1], 'lama' => 5], ['id' => ['x'], 'lama' => 0], ['semua' => 1, 'lama' => 0], ['id' => range(1, 501), 'lama' => 0], ['semua' => 1, 'terbaru' => 9, 'jenis' => 'lain', 'lama' => 0]] as $salah) {
      $this->post('/threatwatch/lalu-lintas/blokir', $salah)->assertSessionHasErrors();
    }
  }

  public function test_pilih_semua_ip_yang_cocok_di_log_keamanan(): void
  {
    $this->sebagaiAdmin();
    Kunjungan::query()->delete();
    $ip = array_map(fn ($n) => "45.2.0.$n", range(1, 60));
    $this->catatGagal(array_fill_keys($ip, 2));
    $this->catatGagal(['45.2.1.1' => 1, '45.2.1.2' => 1], ['jenis' => 'serangan', 'aturan' => 'Cari webshell']);
    $this->catatGagal(['45.2.0.1' => 1], ['jenis' => 'login_berhasil']);
    $this->catatGagal(['45.2.3.1' => 1], ['waktu' => now()->subDays(2)]);
    $terbaru = Kunjungan::where('jenis', 'login_gagal')->where('ip', 'like', '45.2.0.%')->max('id');

    $this->get('/threatwatch/lalu-lintas')->assertSee('Pilih semua 61 IP')->assertSee('Semua yang tercatat hari ini');
    $this->get('/threatwatch/lalu-lintas?jenis=login_gagal&halaman=3')->assertSee('Pilih semua 59 IP')->assertSee('Semua yang cocok dengan saringan')
      ->assertSee('name="terbaru" value="' . $terbaru . '"', false)->assertSee('<input type="hidden" name="jenis" value="login_gagal">', false);
    $this->get('/threatwatch/lalu-lintas?jenis=serangan')->assertDontSee('data-cocok=', false);
    $this->assertStringContainsString('Pilih semua 61 IP', $this->getJson('/threatwatch/lalu-lintas?sejak=x')->assertOk()->json('cocok'), 'ikut diperbarui otomatis');

    $this->catatGagal(['45.2.4.1' => 55], ['jenis' => 'dibatasi']);
    $this->get('/threatwatch/lalu-lintas?jenis=dibatasi')->assertSee('rel="next"', false)->assertDontSee('data-cocok=', false); // semuanya milik satu IP, yang sudah ada di halaman ini
    $this->catatGagal(['45.2.2.1' => 1]);
    $kirim = fn (array $isi) => $this->from('/threatwatch/lalu-lintas')->followingRedirects()->post('/threatwatch/lalu-lintas/blokir', $isi + ['semua' => 1, 'lama' => 86400, 'terbaru' => $terbaru])->assertOk();
    $kirim(['jenis' => 'login_gagal', 'cari' => '45.2.0.6', 'id' => [Kunjungan::max('id')]])->assertSee('2 IP diblokir selama 1 hari.');
    $this->assertSame(['45.2.0.6', '45.2.0.60'], Blokir::aktif()->orderBy('id')->pluck('ip')->all());
    $kirim(['jenis' => 'login_gagal'])->assertSee('57 IP diblokir selama 1 hari.');
    $this->assertSame([], Blokir::aktif()->whereNotIn('ip', array_slice($ip, 1))->pluck('ip')->all(), 'yang pernah berhasil login, di luar saringan, hari lain, atau tercatat setelah halamannya dibuka tidak ikut');
    $kirim(['jenis' => 'login_gagal'])->assertSee('Tidak ada yang berubah');
    $this->from('/threatwatch/lalu-lintas')->post('/threatwatch/lalu-lintas/blokir', ['semua' => 0, 'lama' => 0])->assertSessionHasErrors('id');
  }

  public function test_pilih_semua_di_log_keamanan_dibatasi_lima_ratus(): void
  {
    $this->sebagaiAdmin();
    Kunjungan::query()->delete();
    $this->catatGagal(array_fill_keys(array_map(fn ($n) => '45.3.' . intdiv($n, 200) . '.' . $n % 200, range(0, 519)), 1));
    $this->get('/threatwatch/lalu-lintas')->assertSee('Pilih 500 IP terbaru')->assertSee('data-cocok="500"', false)->assertSee('Semua yang tercatat hari ini, 500 yang terbaru');
    $this->from('/threatwatch/lalu-lintas')->followingRedirects()->post('/threatwatch/lalu-lintas/blokir', ['semua' => 1, 'terbaru' => Kunjungan::max('id'), 'lama' => 86400])->assertSee('500 IP diblokir selama 1 hari.');
    $this->assertSame([500, false, true], [Blokir::aktif()->count(), Blokir::where('ip', '45.3.0.19')->exists(), Blokir::where('ip', '45.3.0.20')->exists()], 'yang tersisa yang paling lama');
  }

  /** Setelah semua yang tersaring diblokir, halaman yang sedang dibuka mungkin sudah tidak ada. */
  public function test_kabar_blokir_massal_tetap_tampil_saat_halamannya_habis(): void
  {
    $this->sebagaiAdmin();
    Kunjungan::query()->delete();
    $this->catatGagal(array_fill_keys(array_map(fn ($n) => "45.4.0.$n", range(1, 60)), 1));
    $this->from('/threatwatch/lalu-lintas?keadaan=belum&halaman=2')->followingRedirects()
      ->post('/threatwatch/lalu-lintas/blokir', ['id' => Kunjungan::orderBy('id')->limit(10)->pluck('id')->all(), 'lama' => 86400, 'keadaan' => 'belum'])
      ->assertOk()->assertSee('10 IP diblokir selama 1 hari.')->assertSee('Menampilkan <b>1–50</b> dari <b>50</b> catatan', false);
  }

  public function test_baris_404_ditulis_404(): void
  {
    $this->sebagaiAdmin();
    Kunjungan::query()->delete();
    $this->catatGagal(['45.5.0.1' => 1], ['jenis' => 'tidak_ada', 'aturan' => null, 'alamat' => '/lama']);
    $isi = $this->get('/threatwatch/lalu-lintas')->assertSee('Tidak ditemukan <small>1</small>', false)->getContent();
    $this->assertMatchesRegularExpression('~<span class="jenis tidak_ada"><svg.+?</svg>\s*404</span>\s*<b class="tebakan">.*?</b>\s*<span class="redup">Halaman tidak ada</span>~s', $isi);
  }

  public function test_setiap_kejadian_punya_alasan(): void
  {
    $baris = fn (string $jenis, string $alamat, ?string $aturan = null) => ['waktu' => now(), 'jenis' => $jenis, 'ip' => self::TAMU, 'jaring' => self::TAMU, 'metode' => 'GET', 'alamat' => $alamat, 'status' => 404, 'aturan' => $aturan];
    $harap = [
      ['tidak_ada', '/berita/lama.html?x=a.jpg', null, 'Halaman tidak ada', 'Banyak 404, pemindai otomatis'], ['tidak_ada', '/arsip/2024', null, 'Halaman tidak ada', 'Banyak 404, pemindai otomatis'],
      ['tidak_ada', '/foto/a.jpeg', null, 'Gambar atau berkas tidak ada', 'Banyak 404, pemindai otomatis'], ['tidak_ada', '/dokumen/a.PDF?v=1', null, 'Gambar atau berkas tidak ada', 'Banyak 404, pemindai otomatis'],
      ['login_berhasil', '/login', null, 'Login aplikasi', ''], ['diblokir', '/', '', 'IP sedang diblokir', 'IP sedang diblokir'],
      ['serangan', '/wp-login.php', 'Cari celah WordPress', 'Cari celah WordPress', 'Cari celah WordPress'], ['login_gagal', '/login', 'Sandi salah', 'Sandi salah', 'Tebak password login'],
    ];
    Kunjungan::insert(array_map(fn ($h) => $baris($h[0], $h[1], $h[2]), $harap));
    $this->assertSame(array_map(fn ($h) => [$h[3], $h[4]], $harap), Kunjungan::orderBy('id')->get()->map(fn (Kunjungan $k) => [$k->alasan(), $k->alasanBlokir()])->all());

    app(DaftarBlokir::class)->blokir('36.85.9.9', 60, 'x'); // supaya barisnya boleh diblokir dari sini
    $this->dari('36.85.9.8')->sebagaiAdmin();
    $this->get('/threatwatch/lalu-lintas')->assertSee('Gambar atau berkas tidak ada')->assertSee('Login aplikasi')->assertSee('data-alasan="Banyak 404, pemindai otomatis"', false)->assertDontSee('data-alasan="Login aplikasi"', false);
    $this->assertSame([], array_filter(json_decode($this->get('/threatwatch/lalu-lintas/unduh')->getContent(), true)['kunjungan'], fn ($k) => ! ($k['aturan'] ?? '')));
    $this->get('/threatwatch')->assertSee('data-alasan="Cari celah WordPress"', false);
  }

  public function test_baris_diblokir_tidak_tampak_seperti_serangan_baru(): void
  {
    $this->lindungi();
    foreach (['/docker-compose.yml', '/phpinfo.php', '/composer.json', '/info.php'] as $alamat) {
      $this->get($alamat);
    }
    $this->dari('36.85.9.8')->sebagaiAdmin();
    preg_match_all('~<tr.*?</tr>~s', $this->get('/threatwatch/lalu-lintas?cari=' . self::TAMU)->assertOk()->getContent(), $m);
    $baris = array_values(array_filter($m[0], fn ($b) => str_contains($b, 'data-id=')));
    $ada = fn (string $isi) => array_map(fn ($b) => str_contains($b, $isi), $baris); // yang terbaru paling atas
    $this->assertSame([true, false, false, false], $ada('Ditolak, IP sudah diblokir'));
    $this->assertSame([true, false, false, false], $ada('<div class="lipat redup">Alasan blokir: Cari file rahasia (.env, .git)</div>'));
    $this->assertSame([false, true, true, true], $ada('<span class="redup">Cari file rahasia (.env, .git)</span>'));
    $this->assertSame([false, true, false, false], $ada('<span class="pemicu" role="img" title="IP diblokir karena kejadian ini"'));
    $this->assertSame([true, true, false, false], $ada('data-status="403"'));
  }

  public function test_nama_menu(): void
  {
    $this->sebagaiAdmin();
    foreach (['' => 'Beranda', '/lalu-lintas' => 'Log Keamanan'] as $alamat => $nama) {
      $isi = $this->get("/threatwatch$alamat")->assertOk()->assertSee("<h1>$nama</h1>", false)->assertDontSee('Lalu lintas')->assertDontSee('Ringkasan')->getContent();
      $this->assertMatchesRegularExpression('~aria-current="page" ?><span class="petak">.*?</span>' . $nama . '\s~s', $isi);
    }
  }

  public function test_dasbor_tidak_boleh_diindeks(): void
  {
    $ada = fn ($jawab) => $jawab->assertHeader('X-Robots-Tag', 'noindex, nofollow');
    $ada($this->get('/threatwatch')->assertNotFound());
    $ada($this->get('/threatwatch/tidak-ada')->assertNotFound());
    $ada($this->get(TautanMasuk::alamat())->assertOk()->assertSee('<meta name="robots" content="noindex,nofollow">', false));
    $this->sebagaiAdmin();
    foreach (['', '/lalu-lintas', '/blokir', '/pemeriksaan', '/angka?halaman=blokir', '/lalu-lintas/unduh', '/lalu-lintas?sejak=0', '/pemeriksaan/pembaruan'] as $alamat) {
      $ada($this->get("/threatwatch$alamat")->assertOk());
    }
    foreach (['/', '/tidak-ada', '/threatwatch-lain'] as $alamat) {
      $this->get($alamat)->assertHeaderMissing('X-Robots-Tag');
    }
    config(['threatwatch.aktif' => false]);
    $ada($this->get('/threatwatch'));
  }

  public function test_logo_di_header_ponsel_menuju_ringkasan(): void
  {
    $this->sebagaiAdmin();
    $this->get('/threatwatch/blokir')->assertSee('<a href="' . route('threatwatch.ringkasan') . '" title="Ke Beranda"><img', false);
  }

  public function test_kotak_centang_dan_ikon_pemilik_ip(): void
  {
    $this->get('/cari?q=<script>alert(1)</script>');
    app(DaftarBlokir::class)->blokir('36.85.9.9', null, 'x');
    app(DaftarBlokir::class)->blokir('36.85.9.10', 3600, 'x');
    app(DaftarBlokir::class)->usulkan('2404:c0:1:2::1', 'x');
    $this->sebagaiAdmin();

    $isi = $this->get('/threatwatch/blokir')->assertOk()->assertSee('data-cek-ip="36.85.9.9"', false)->assertSee('data-cek-ip="2404:c0:1:2::1"', false)
      ->assertSee('id="tw-massal-aktif"', false)->assertSee('id="tw-massal-usulan"', false)->assertSee('id="dialog-pemilik"', false)->getContent();
    $this->assertSame([2, 1], [substr_count($isi, 'form="tw-massal-aktif"'), substr_count($isi, 'form="tw-massal-usulan"')]);
    $this->assertSame(1, preg_match_all('/data-pilih="[^"]+"\s+data-permanen/', $isi), 'yang sudah permanen ditandai');

    $ikon = 'data-cek-ip="' . self::TAMU . '"';
    $this->get('/threatwatch/lalu-lintas')->assertSee($ikon, false)->assertSee('id="dialog-pemilik"', false);
    $this->assertStringContainsString($ikon, $this->getJson('/threatwatch/lalu-lintas?sejak=0')->json('html'), 'baris yang menyusul juga punya ikonnya');
    $this->get('/threatwatch')->assertSee(self::TAMU)->assertDontSee('data-cek-ip="', false);
  }

  public function test_angka_langsung_hanya_mengirim_potongannya(): void
  {
    $this->get('/threatwatch/angka')->assertNotFound();
    $this->sebagaiAdmin();
    $this->get('/threatwatch')->assertOk()->assertSee('data-angka-langsung="' . route('threatwatch.angka', ['halaman' => 'ringkasan']) . '"', false);

    app(DaftarBlokir::class)->blokir('36.85.9.9', 3600, 'x');
    $potongan = fn (string $halaman) => preg_match_all('/data-angka="([\w-]+)"/', $this->get("/threatwatch/angka?halaman=$halaman")->assertOk()->assertDontSee('<html', false)->getContent(), $m) ? $m[1] : [];
    $menu = ['nadi', 'menu-blokir', 'menu-pemeriksaan'];
    $this->assertSame($menu, $potongan('pengaturan'));
    $this->get('/threatwatch/angka')->assertSee('data-tanda="' . session()->token() . '"', false);
    $this->assertSame([...$menu, 'strip', 'status', 'grafik', 'tabel', 'teratas', 'negara'], $potongan('ringkasan'));
    $this->assertSame([...$menu, 'blokir'], $potongan('blokir'));

    // Potongannya harus persis sama dengan yang ada di halamannya, supaya yang diganti di layar hanya yang berubah.
    $ambil = fn (string $isi, string $nama) => preg_match('~<(\w+)[^>]* data-angka="' . $nama . '".*?</\1>~s', $isi, $m) ? preg_replace('/^ +/m', '', $m[0]) : $this->fail($nama);
    foreach (['ringkasan' => ['', ['nadi', 'menu-blokir', 'strip', 'status', 'grafik', 'tabel', 'teratas', 'negara']], 'blokir' => ['/blokir', ['menu-blokir', 'blokir']]] as $halaman => [$alamat, $nama]) {
      [$penuh, $angka] = [$this->get("/threatwatch$alamat")->getContent(), $this->get("/threatwatch/angka?halaman=$halaman")->getContent()];
      foreach ($nama as $n) {
        $this->assertSame($ambil($penuh, $n), $ambil($angka, $n));
      }
    }
  }

  public function test_angka_langsung_tidak_menelan_pesan_halaman_berikutnya(): void
  {
    $this->sebagaiAdmin();
    $this->from('/threatwatch/blokir')->post('/threatwatch/blokir', ['ip' => '36.85.9.9', 'lama' => 3600, 'alasan' => 'x'])->assertSessionHasNoErrors();
    $this->get('/threatwatch/angka?halaman=blokir')->assertOk()->assertDontSee('36.85.9.9 diblokir');
    $this->getJson('/threatwatch/lalu-lintas?sejak=0')->assertOk();
    $this->get('/threatwatch/blokir')->assertSee('36.85.9.9 diblokir selama 1 jam.');
    $this->get('/threatwatch/angka')->assertOk();
    $this->get('/threatwatch/blokir')->assertDontSee('36.85.9.9 diblokir selama 1 jam.');
  }

  public function test_angka_langsung_bisa_dimatikan(): void
  {
    $this->sebagaiAdmin();
    $this->get('/threatwatch/pengaturan')->assertSee('name="langsung" value="1" checked', false);
    app(Pengaturan::class)->simpan(['langsung' => false]);

    $this->get('/threatwatch')->assertOk()->assertDontSee('data-angka-langsung="', false)->assertDontSee('class="denyut"', false);
    $this->get('/threatwatch/angka?halaman=ringkasan')->assertNoContent();
    $this->get('/threatwatch/pengaturan')->assertDontSee('name="langsung" value="1" checked', false);
  }

  public function test_pengaturan_disimpan_dan_langsung_berlaku(): void
  {
    app(DaftarBlokir::class)->blokir('36.85.9.9', null, 'x');
    $this->sebagaiAdmin();
    $isi = ['mode' => 'lindungi', 'serangan' => 5, 'lama_blokir' => 86400, 'banyak_404' => 50, 'permintaan_per_menit' => 300,
      'gagal_login' => 6, 'lama_blokir_login' => 3600, 'lama_blokir_link' => 86400, 'lama_blokir_luar' => 86400, 'nama_terlarang' => "admin\r\nroot", 'daftar_putih' => '36.85.9.0/24', 'lama_ingat' => 604800];
    $this->post('/threatwatch/pengaturan', $isi)->assertSessionHasNoErrors();

    $aturan = $this->app->make(Pengaturan::class);
    $this->assertTrue($aturan->melindungi());
    $this->assertSame([5, 604800, ['admin', 'root'], ['36.85.9.0/24']], [$aturan->ambil('serangan'), $aturan->ambil('lama_ingat'), $aturan->ambil('nama_terlarang'), $aturan->ambil('daftar_putih')]);
    $this->assertSame(0, Blokir::aktif()->count(), 'IP di daftar putih dibebaskan');
    $this->assertSame([false, false], [$aturan->ambil('bertingkat'), $aturan->ambil('langsung')], 'kotak yang tidak dicentang berarti mati');
    $this->post('/threatwatch/pengaturan', ['bertingkat' => '1', 'langsung' => '1'] + $isi)->assertSessionHasNoErrors();
    $this->assertTrue($this->app->make(Pengaturan::class)->ambil('bertingkat') && $this->app->make(Pengaturan::class)->ambil('langsung'));
    $this->get('/threatwatch/pengaturan')->assertSee('name="bertingkat" value="1" checked', false)->assertSee('data-buat-sandi', false);

    foreach (['bukan-ip', '1.2.3.4/99', '0.0.0.0/0'] as $salah) {
      $this->post('/threatwatch/pengaturan', ['daftar_putih' => $salah] + $isi)->assertSessionHasErrors('daftar_putih');
    }
    $this->post('/threatwatch/pengaturan', ['lama_ingat' => 999 * 86400] + $isi)->assertSessionHasErrors('lama_ingat');
  }

  public function test_pemilik_ip(): void
  {
    $kartu = fn (string $peran, string $nama, ?string $jenis = null) => ['roles' => [$peran], 'vcardArray' => ['vcard', [...($jenis ? [['kind', [], 'text', $jenis]] : []), ['fn', [], 'text', $nama]]]];
    Http::fake([
      '*/36.85.1.3' => Http::response(['name' => 'TELKOMNET', 'country' => 'ID', 'startAddress' => '36.80.0.0', 'endAddress' => '36.95.255.255', 'entities' => [$kartu('abuse', 'Petugas'), $kartu('registrant', 'PT Telkom Indonesia')]]),
      // Asia Pasifik: kontaknya petugas teknis, nama perusahaannya di keterangan.
      '*/203.83.40.8' => Http::response(['name' => 'MYREPUBLIC-ID', 'country' => 'ID', 'entities' => [$kartu('technical', 'Nama Petugas', 'individual')], 'remarks' => [['title' => 'remarks', 'description' => ['Lapor ke …']], ['title' => 'description', 'description' => ['PT. Eka Mas Republik', 'Internet Service Provider']]]]),
      // Eropa: pemegang haknya bisa beberapa, yang perorangan bukan perusahaannya.
      '*/185.220.101.1' => Http::response(['name' => 'ARTIKEL10', 'country' => 'DE', 'entities' => [$kartu('registrant', 'ARTIKEL10-MNT', 'individual'), $kartu('registrant', 'Artikel10 e.V.', 'org')]]),
      '*/102.130.113.1' => Http::response(['country' => 'ZA', 'entities' => [$kartu('technical', 'Nama Petugas', 'individual')]]),
      '*/8.8.8.8' => Http::response(['handle' => 'x']),
      '*/165.99.1.1' => Http::response(['name' => 'IANA-BLOCK', 'country' => 'ID', 'startAddress' => '0.0.0.0', 'endAddress' => '255.255.255.255']),
      '*' => Http::response('', 429),
    ]);
    $this->sebagaiAdmin();
    $cek = fn (string $ip) => $this->getJson("/threatwatch/pemilik-ip?ip=$ip");

    $cek('36.85.1.3')->assertExactJson(['pemilik' => 'PT Telkom Indonesia · TELKOMNET · Indonesia', 'rincian' => ['pemilik' => 'PT Telkom Indonesia', 'jaringan' => 'TELKOMNET', 'negara' => 'Indonesia', 'rentang' => '36.80.0.0 – 36.95.255.255']]);
    $cek('203.83.40.8')->assertJsonPath('pemilik', 'PT. Eka Mas Republik · MYREPUBLIC-ID · Indonesia');
    $cek('185.220.101.1')->assertJsonPath('pemilik', 'Artikel10 e.V. · ARTIKEL10 · Jerman');
    $cek('102.130.113.1')->assertExactJson(['pemilik' => 'Afrika Selatan', 'rincian' => ['negara' => 'Afrika Selatan']]);
    $this->assertStringContainsString('"rincian":{}', $cek('8.8.8.8')->assertJsonPath('pemilik', 'Tidak diketahui')->getContent());
    $cek('165.99.1.1')->assertJsonPath('pemilik', 'Tidak diketahui'); // blok seluruh IPv4, bukan pemiliknya
    $cek('192.168.1.1')->assertExactJson(['pemilik' => 'IP lokal']);
    Http::assertSentCount(6);

    $cek('36.85.1.3')->assertJsonPath('rincian.negara', 'Indonesia');
    $cek('8.8.8.8')->assertOk();
    Http::assertSentCount(6); // diingat sehari
    $cek('9.9.9.9')->assertStatus(502)->assertExactJson(['pemilik' => 'Tidak bisa diperiksa sekarang']);
    $cek('bukan-ip')->assertStatus(422);
  }
}
