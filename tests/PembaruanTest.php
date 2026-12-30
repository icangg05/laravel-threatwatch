<?php

namespace Threatwatch\Tests;

use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Sleep;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use Threatwatch\Pembaru;
use Threatwatch\Pemeriksa;
use Threatwatch\Telegram;
use Threatwatch\Threatwatch;

/** Sisi dasbornya. Pekerjaannya sendiri diuji di PekerjaTest. */
class PembaruanTest extends TestCase
{
  private const PAKET = [['nama' => 'contoh/paket', 'versi' => '1.0.0', 'aman' => '1.1.0', 'tingkat' => 3, 'celah' => [['id' => 'CVE-1', 'judul' => 'Bocor', 'tingkat' => 3, 'tautan' => null]]]];

  private const UBAH = [['nama' => 'contoh/paket', 'dari' => '1.0.0', 'ke' => '1.1.0'], ['nama' => 'contoh/baru', 'dari' => null, 'ke' => '3.0.0']];

  private string $proyek;

  protected function setUp(): void
  {
    parent::setUp();
    $this->withoutMiddleware([ValidateCsrfToken::class]);
    Sleep::fake();
    Http::fake(['api.telegram.org/*' => Http::response(['ok' => true, 'result' => ['chat' => ['title' => 'Kanal Uji']]]), 'packagist.org/*' => Http::response(['advisories' => []]), '*' => Http::response('', 500)]);
    $this->proyek = realpath(sys_get_temp_dir()) . '/tw-baru-' . bin2hex(random_bytes(5));
    $this->isi('composer.json', '{}');
    $this->isi('composer.lock', '{"packages": []}');
    $this->isi('vendor/composer/installed.json', '{"packages": []}');
    $this->isi('vendor/autoload.php', '<?php // lama');
    $this->isi('vendor/contoh/paket/src/Alat.php', '<?php class Alat {}');
    $this->isi('vendor/contoh/lain/src/Lain.php', '<?php class Lain {}');
    $this->isi('public/index.php', '<?php require "../vendor/autoload.php";');
    $this->app->setBasePath($this->proyek);
    $this->app->usePublicPath("{$this->proyek}/public");
  }

  protected function tearDown(): void
  {
    File::deleteDirectory($this->proyek);
    parent::tearDown();
  }

  public function test_tanpa_syaratnya_yang_ditawarkan_perintah_manual(): void
  {
    $this->periksa();
    $this->hasil(['paket' => ['diperiksa' => 2, 'paket' => [...self::PAKET, ['nama' => 'contoh/besar', 'aman' => '4.2.0'] + self::PAKET[0]]]]);
    $this->sebagaiAdmin();
    $this->assertSame(1, substr_count($this->get('/threatwatch/pemeriksaan')->getContent(), 'Versi besar, perbarui manual'), 'hanya 1.0.0 ke 4.2.0');

    // vendor yang sedang memuat tes ini memang bukan milik proyek itu
    $this->get('/threatwatch/pemeriksaan')->assertOk()->assertDontSee('Perbarui paket')->assertSee('composer update contoh/paket contoh/besar -W')->assertSee('Folder vendor tidak berada di folder proyeknya.');
    $this->post('/threatwatch/pemeriksaan/pembaruan/rencana', ['jenis' => 'paket'])->assertRedirect()->assertSessionHasErrors('pembaruan');
    $this->post('/threatwatch/pemeriksaan/pembaruan/rencana', ['jenis' => 'semua'])->assertSessionHasErrors('jenis');
    File::delete("{$this->proyek}/composer.lock");
    $this->assertStringContainsString('composer.lock tidak ada', Pembaru::halangan());
    $this->assertDirectoryDoesNotExist(Threatwatch::folder('pembaruan'));
  }

  public function test_daftar_versi_dan_sandinya(): void
  {
    $sandi = $this->sebagaiAdmin();
    $this->keadaan(['selesai' => 'siap', 'ubah' => self::UBAH, 'manual' => [['nama' => 'contoh/sulit', 'versi' => '1.0', 'aman' => '1.4'], ['nama' => 'contoh/besar', 'versi' => '1.0', 'aman' => '2.0'], ['nama' => 'contoh/buntu', 'versi' => '1.0', 'aman' => null]], 'darurat' => 'token-darurat', 'composer' => 'Composer 2.11.4, diunduh']);

    $this->get('/threatwatch/pemeriksaan')->assertOk()->assertSee('Siap diperbarui')->assertSee('Composer 2.11.4, diunduh')->assertSee('1.1.0')->assertSee('Baru')
      ->assertSee('perlu versi 1.4, yang belum diizinkan composer.json')->assertSee('perlu versi 2.0, yang beda versi besar')->assertSee('belum ada versi yang memperbaikinya')->assertSee('/threatwatch?threatwatch-kembalikan=token-darurat')->assertSee('Pasang sekarang');
    foreach (['pasang', 'kembalikan'] as $aksi) {
      $this->post("/threatwatch/pemeriksaan/pembaruan/$aksi", ['id' => 'abc'])->assertSessionHasErrors(['sandi' => 'Tulis sandi dasbor.']);
      $this->post("/threatwatch/pemeriksaan/pembaruan/$aksi", ['id' => 'abc', 'sandi' => 'salah'])->assertSessionHasErrors(['sandi' => 'Sandi dasbor tidak cocok, jadi tidak ada yang diubah.']);
    }
    $this->post('/threatwatch/pemeriksaan/pembaruan/pasang', ['id' => 'lain', 'sandi' => $sandi])->assertSessionHasErrors(['pembaruan' => 'Daftar versinya sudah tidak berlaku. Tekan Perbarui lagi.']);
    $this->post('/threatwatch/pemeriksaan/pembaruan/kembalikan', ['sandi' => $sandi])->assertSessionHasErrors(['pembaruan' => 'Cadangannya sudah tidak ada.']);

    $this->travel(61)->minutes();
    $this->keadaan(['selesai' => 'siap', 'waktu' => time() - 3601]);
    $this->get('/threatwatch/pemeriksaan')->assertDontSee('Siap diperbarui');
  }

  public function test_kemajuan_dan_proses_yang_terputus(): void
  {
    $this->sebagaiAdmin();
    $this->keadaan(['selesai' => null, 'kerja' => 'pasang', 'persen' => 48, 'tulisan' => 'Memeriksa isi paket baru']);
    $kunci = fopen(Threatwatch::folder('pembaruan/kunci'), 'c');
    flock($kunci, LOCK_EX);

    $this->getJson('/threatwatch/pemeriksaan/pembaruan')->assertExactJson(['selesai' => false, 'persen' => 48, 'kerja' => 'Memeriksa isi paket baru', 'versi' => Threatwatch::VERSI]);
    $this->get('/threatwatch/pemeriksaan')->assertSee('data-pembaruan', false)->assertSee('Halaman ini boleh ditutup')->assertDontSee('data-dialog="dialog-kembalikan"', false);
    $this->post('/threatwatch/pemeriksaan/pembaruan/tutup');
    $this->assertFileExists(Threatwatch::folder('pembaruan/keadaan.json'), 'yang sedang berjalan tidak bisa ditutup');
    $this->cadangan();
    $this->get('/threatwatch/pemeriksaan')->assertDontSee('Kembalikan ke semula');
    File::deleteDirectory(Threatwatch::folder('pembaruan/cadangan'));
    fclose($kunci);

    $this->getJson('/threatwatch/pemeriksaan/pembaruan')->assertJsonPath('selesai', true);
    $this->get('/threatwatch/pemeriksaan')->assertSee('Prosesnya terputus sebelum selesai. Situsnya tidak berubah.');

    // Matinya setelah paketnya ditukar dan lolos: pembaruannya berhasil.
    $this->cadangan();
    $this->assertSame('baik', Pembaru::keadaan()['selesai']);
  }

  /** Peramban hanya mengisikan sandi tersimpan, dan tidak menawarkan menyimpannya lagi, bila isiannya bertipe password dan ada nama akunnya. */
  public function test_sandi_tersimpan_di_peramban_bisa_dipakai(): void
  {
    $this->sebagaiAdmin();
    $this->keadaan(['selesai' => 'siap', 'ubah' => self::UBAH, 'manual' => [], 'composer' => 'Composer 2']);
    $isi = $this->get('/threatwatch/pemeriksaan')->assertOk()->getContent();
    $nama = \Threatwatch\Akun::USERNAME;
    $this->assertMatchesRegularExpression("~<form class=\"formulir setujui\".*?<input type=\"text\" value=\"$nama\" autocomplete=\"username\" readonly hidden>.*?<input id=\"tw-sandi\" name=\"sandi\" type=\"password\" autocomplete=\"current-password\" required.*?</form>~s", $isi);
  }

  public function test_hasil_dan_cadangannya(): void
  {
    $this->sebagaiAdmin();
    $this->cadangan();
    $this->keadaan(['selesai' => 'baik', 'ubah' => self::UBAH]);
    $this->get('/threatwatch/pemeriksaan')->assertSee('Paket sudah diperbarui')->assertSee('2 paket berubah')->assertSee('data-dialog="dialog-kembalikan"', false)
      ->assertSeeInOrder(['contoh/<wbr>paket', 'class="lama"', '1.0.0', 'class="kini"', '1.1.0', 'contoh/<wbr>baru', 'Baru', 'class="kini"', '3.0.0'], false);
    $this->get('/threatwatch/pemeriksaan/pembaruan/composer.lock')->assertOk()->assertDownload('composer.lock');

    // Di komputer sendiri composer.lock-nya sudah berubah di tempat; hanya dari server perlu dibawa pulang.
    foreach (['localhost', '192.168.1.20', 'proyek.test'] as $host) {
      $this->get("http://$host/threatwatch/pemeriksaan")->assertSee('Paket sudah diperbarui')->assertDontSee('Unduh composer.lock')->assertDontSee('di-commit')->assertSee('data-dialog="dialog-kembalikan"', false);
    }
    $this->get('http://situs.example/threatwatch/pemeriksaan')->assertSee('Unduh composer.lock');

    $this->keadaan(['selesai' => 'kembali', 'galat' => '/ menjawab 500, sebelumnya 200.', 'rinci' => 'Class <b>hilang</b>']);
    $this->get('/threatwatch/pemeriksaan')->assertSee('Gagal, paket lama dikembalikan')->assertSee('/ menjawab 500')->assertSee('Class &lt;b&gt;hilang', false);

    $this->post('/threatwatch/pemeriksaan/pembaruan/tutup')->assertRedirect('/threatwatch/pemeriksaan');
    $this->get('/threatwatch/pemeriksaan')->assertDontSee('Gagal, paket lama dikembalikan')
      ->assertSee('Kembalikan ke semula')->assertSee('Versi sebelumnya disimpan sampai ' . \Threatwatch\Tampilan::tanggal(now()->addDays(30)))->assertSee('data-dialog="dialog-kembalikan"', false)->assertDontSee('Unduh composer.lock')->assertDontSee('Paket sudah diperbarui');

    // Vendor yang diunggah lewat cara lain: cadangan itu tidak cocok lagi.
    $this->isi('vendor/composer/installed.json', '{"packages": [1]}');
    $this->get('/threatwatch/pemeriksaan')->assertDontSee('dialog-kembalikan')->assertDontSee('Kembalikan ke semula');
  }

  public function test_link_darurat_mati_setelah_dasbornya_terbuka(): void
  {
    $this->sebagaiAdmin();
    $berlaku = fn () => json_decode(File::get(Threatwatch::folder('pembaruan/cadangan/info.json')), true)['darurat_sampai'] > time();
    $this->cadangan(['darurat' => 'token', 'darurat_sampai' => time() + 86400]);
    $this->get('/')->assertOk();
    $this->assertTrue($berlaku(), 'halaman umum yang terbuka belum membuktikan dasbornya jalan');

    $kunci = fopen(Threatwatch::folder('pembaruan/kunci'), 'c');
    flock($kunci, LOCK_EX);
    $this->get('/threatwatch')->assertOk();
    $this->assertTrue($berlaku(), 'prosesnya belum selesai');
    fclose($kunci);

    $this->get('/threatwatch')->assertOk();
    $this->assertFalse($berlaku());
    $this->assertSame(self::UBAH, Pembaru::cadangan()['ubah'], 'tombol Kembalikan tetap ada');
  }

  public function test_dikembalikan_setelah_hasilnya_ditutup(): void
  {
    $this->sebagaiAdmin();
    $this->tulis('keadaan.json', ['kerja' => 'kembalikan', 'selesai' => 'kembali', 'galat' => null, 'waktu' => time(), 'oleh' => 'link darurat']); // ditulis link darurat versi sebelum ini
    $this->get('/threatwatch/pemeriksaan')->assertOk()->assertSee('Paket lama dikembalikan');
  }

  public function test_dikirim_tanpa_pindah_halaman(): void
  {
    $sandi = $this->sebagaiAdmin();
    $this->postJson('/threatwatch/pemeriksaan/pembaruan/kembalikan', ['sandi' => 'salah'])->assertStatus(422)->assertJsonPath('errors.sandi.0', 'Sandi dasbor tidak cocok, jadi tidak ada yang diubah.');
    $this->postJson('/threatwatch/pemeriksaan/pembaruan/kembalikan', ['sandi' => $sandi])->assertStatus(409)->assertExactJson(['message' => 'Cadangannya sudah tidak ada.']);
  }

  public function test_hanya_untuk_yang_sudah_masuk(): void
  {
    $this->get('/threatwatch/pemeriksaan/pembaruan')->assertNotFound();
    $this->get('/threatwatch/pemeriksaan/pembaruan/composer.lock')->assertNotFound();
    foreach (['rencana', 'pasang', 'kembalikan', 'tutup'] as $aksi) {
      $this->post("/threatwatch/pemeriksaan/pembaruan/$aksi")->assertNotFound();
    }
  }

  public function test_hanya_kode_yang_ditukar_yang_disetujui(): void
  {
    $this->periksa();
    foreach (['vendor/contoh/paket/src/Alat.php' => '<?php class Alat { /* baru */ }', 'vendor/contoh/paket/src/Tambahan.php' => '<?php class Tambahan {}', 'vendor/autoload.php' => '<?php // baru',
      'vendor/contoh/lain/src/Lain.php' => '<?php class Lain { /* bukan dari pembaruan */ }'] as $berkas => $isi) {
      $this->isi($berkas, $isi);
    }
    $this->tulis('terima.json', ['vendor/composer', 'vendor/autoload.php', 'vendor/contoh/paket']);
    $this->get('/')->assertOk(); // kunjungan biasa pun menyetujuinya, mis. setelah link darurat

    $this->assertFileDoesNotExist(Threatwatch::folder('pembaruan/terima.json'));
    $this->periksa();
    $this->assertSame([['vendor/contoh/lain/src/Lain.php', 'berubah']], array_map(fn ($b) => [$b[0], $b[1]], Pemeriksa::hasil()['berubah']));

    // Webshell di dalam paketnya tetap ketahuan.
    $this->isi('vendor/contoh/paket/src/x.php', '<?php eval($_POST["x"]);');
    $this->tulis('terima.json', ['vendor/contoh/paket']);
    $this->get('/');
    $this->assertSame(['vendor/contoh/paket/src/x.php'], array_column(Pemeriksa::hasil()['bahaya'], 'berkas'));
  }

  public function test_isi_paket_baru_diperiksa_sebelum_dipasang(): void
  {
    $this->tulis('rencana.json', ['ubah' => self::UBAH]);
    $this->isiBaru('vendor/contoh/paket/src/Alat.php', '<?php class Alat {}');
    $this->artisan('threatwatch:update', ['--langkah' => 'periksa'])->assertSuccessful();

    $this->isiBaru('vendor/contoh/baru/src/a.php', '<?php system($_GET["c"]);');
    $this->artisan('threatwatch:update', ['--langkah' => 'periksa'])->expectsOutputToContain('vendor/contoh/baru/src/a.php')->assertFailed();
  }

  public function test_dikabarkan_ke_telegram(): void
  {
    $this->app->make(Telegram::class)->simpan(['token' => '123456789:' . str_repeat('A', 35), 'tujuan' => '-1001234567890', 'jenis' => ['pengaturan']]);
    $this->keadaan(['selesai' => null, 'kerja' => 'pasang', 'ubah' => self::UBAH, 'oleh' => 'admin dari 36.85.1.2', 'galat' => 'Halaman <b> galat.']);
    $kunci = fopen(Threatwatch::folder('pembaruan/kunci'), 'c'); // prosesnya sendiri masih hidup saat mengabarkan
    flock($kunci, LOCK_EX);
    foreach (['baik' => ['Paket diperbarui', '<code>contoh/paket</code> 1.0.0 → 1.1.0', '<b>admin</b> dari <code>36.85.1.2</code>'], 'dikembalikan' => ['Paket dikembalikan', '1.1.0 → 1.0.0'], 'kembali' => ['Pembaruan paket gagal', 'Halaman &lt;b&gt; galat.', 'memakai lagi paket yang lama']] as $hasil => $isi) {
      $this->artisan('threatwatch:update', ['--langkah' => 'selesai', '--hasil' => $hasil])->assertSuccessful();
      $teks = Http::recorded(fn ($k) => str_contains($k->url(), 'sendMessage'))->last()[0]['text'];
      foreach ($isi as $bagian) {
        $this->assertStringContainsString($bagian, $teks);
      }
    }
  }

  public function test_daftar_celah_yang_lama_tidak_dipertahankan(): void
  {
    $this->periksa();
    $this->hasil(['paket' => ['diperiksa' => 2, 'paket' => self::PAKET]]);
    $this->app->make(Pemeriksa::class)->perbaruiPaket();
    $this->assertSame([], Pemeriksa::luar()['paket']['paket']);

    // packagist.org sedang tidak menjawab: lebih baik "belum bisa diperiksa" daripada daftar yang salah
    Http::swap(new \Illuminate\Http\Client\Factory);
    Http::fake(['*' => Http::response('', 500)]);
    $this->app->make(Pemeriksa::class)->perbaruiPaket();
    $this->assertNull(Pemeriksa::luar()['paket']);
    $this->assertSame(1, filemtime(Threatwatch::folder('pemeriksaan/hasil.json')), 'kunjungan berikutnya memeriksa lagi');
  }

  public function test_cadangan_lama_dan_sisanya_dibersihkan(): void
  {
    $this->isi('app/Penting.php', '<?php');
    File::makeDirectory(Threatwatch::folder('pembaruan/baru'), recursive: true);
    symlink("{$this->proyek}/app", Threatwatch::folder('pembaruan/baru/app'));
    $this->cadangan(['waktu' => time() - 29 * 86400]);
    $this->periksa();
    $this->assertDirectoryDoesNotExist(Threatwatch::folder('pembaruan/baru'));
    $this->assertFileExists("{$this->proyek}/app/Penting.php");
    $this->assertNotNull(Pembaru::cadangan());

    $this->cadangan(['waktu' => time() - 31 * 86400]);
    $this->periksa();
    $this->assertDirectoryDoesNotExist(Threatwatch::folder('pembaruan/cadangan'));
  }

  /** Selama link daruratnya berlaku, index.php memuat penyelamat.php dari folder pembaruan sebelum Laravel. */
  #[RunInSeparateProcess]
  #[PreserveGlobalState(false)]
  public function test_pemeriksaan_tetap_selesai_selama_link_darurat_berlaku(): void
  {
    File::ensureDirectoryExists(Threatwatch::folder('pembaruan/baru'));
    File::copy(__DIR__ . '/../stubs/pembaruan/penyelamat.php', $salinan = Threatwatch::folder('pembaruan/penyelamat.php'));
    require_once $salinan;

    $this->periksa();
    $this->assertDirectoryDoesNotExist(Threatwatch::folder('pembaruan/baru'));
  }

  // --- alat

  private function periksa(): void
  {
    while (! $this->app->make(Pemeriksa::class)->langkah(5, "{$this->proyek}/public")['selesai']);
  }

  private function hasil(array $luar): void
  {
    $berkas = Threatwatch::folder('pemeriksaan/versi.json');
    File::put($berkas, json_encode($luar + json_decode(File::get($berkas), true)));
  }

  private function keadaan(array $isi): void
  {
    $this->tulis('keadaan.json', $isi + ['id' => 'abc', 'kerja' => 'rencana', 'jenis' => 'paket', 'oleh' => 'admin', 'mulai' => time(), 'waktu' => time(), 'persen' => 100, 'tulisan' => '', 'galat' => null, 'rinci' => '', 'ubah' => [], 'manual' => [], 'composer' => null, 'darurat' => 'x']);
  }

  private function cadangan(array $isi = []): void
  {
    File::ensureDirectoryExists(Threatwatch::folder('pembaruan/cadangan/vendor'));
    $this->tulis('cadangan/info.json', $isi + ['id' => 'abc', 'waktu' => time(), 'jenis' => 'paket', 'ubah' => self::UBAH, 'sidik' => sha1_file("{$this->proyek}/vendor/composer/installed.json")]);
  }

  private function tulis(string $nama, array $isi): void
  {
    File::ensureDirectoryExists(dirname(Threatwatch::folder("pembaruan/$nama")));
    File::put(Threatwatch::folder("pembaruan/$nama"), json_encode($isi));
  }

  private function isiBaru(string $berkas, string $isi): void
  {
    File::ensureDirectoryExists(dirname(Threatwatch::folder("pembaruan/baru/$berkas")));
    File::put(Threatwatch::folder("pembaruan/baru/$berkas"), $isi);
  }

  private function isi(string $berkas, string $isi): void
  {
    File::ensureDirectoryExists(dirname("{$this->proyek}/$berkas"));
    File::put("{$this->proyek}/$berkas", $isi);
  }
}
