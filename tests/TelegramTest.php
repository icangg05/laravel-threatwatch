<?php

namespace Threatwatch\Tests;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Threatwatch\Akun;
use Threatwatch\DaftarBlokir;
use Threatwatch\Models\Kunjungan;
use Threatwatch\Notifikasi;
use Threatwatch\Pengaturan;
use Threatwatch\TautanMasuk;
use Threatwatch\Telegram;
use Threatwatch\Threatwatch;

class TelegramTest extends TestCase
{
  /** Token karangan. Sengaja dipisah dua dan bertuliskan contoh, supaya tidak dikira token asli oleh pemindai rahasia GitHub. */
  private const TOKEN = '123456789:' . 'CONTOH-BUKAN-TOKEN-ASLI-UNTUK-TES-01';

  private const TUJUAN = '-1001234567890';

  private Factory $http;

  /** Jawaban Telegram berikutnya: [status, isi], [0] = tidak tersambung, atau null = berhasil. */
  private ?array $jawab = null;

  protected function setUp(): void
  {
    parent::setUp();
    $this->withoutMiddleware([\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class]);
    $this->travelTo(now()->setTimezone('Asia/Makassar')->setTime(10, 0));
    $this->http = new Factory;
    $this->http->fake(fn (Request $r) => match (true) {
      $this->jawab === null => $this->http->response(['ok' => true, 'result' => ['chat' => ['title' => 'Kanal Uji']]]),
      $this->jawab === [0] => throw new ConnectionException('cURL error 6 for ' . $r->url()),
      default => $this->http->response(['ok' => false] + $this->jawab[1], $this->jawab[0]),
    });
    $this->app->bind(Telegram::class, fn ($app) => new Telegram($app->make(Pengaturan::class), $this->http));
  }

  private function sambungkan(array $jenis = ['blokir', 'usulan', 'login', 'pengaturan', 'harian']): void
  {
    app(Telegram::class)->simpan(['token' => self::TOKEN, 'tujuan' => self::TUJUAN, 'jenis' => $jenis]);
    app(Notifikasi::class)->mulaiUlang();
  }

  /** @return list<string> isi semua pesan yang dikirim sejauh ini */
  private function terkirim(): array
  {
    return $this->http->recorded()->map(fn ($r) => $r[0]['text'])->all();
  }

  public function test_menyimpan_mengirim_uji_dan_token_tidak_pernah_terbaca(): void
  {
    $this->sebagaiAdmin();
    $this->get('/threatwatch/notifikasi')->assertOk()->assertSee('Belum diatur')->assertSee('Cara menyiapkan');
    $this->post('/threatwatch/notifikasi/uji')->assertSessionHasErrors('token');
    $this->assertSame([], $this->terkirim());

    $this->post('/threatwatch/notifikasi', ['token' => ' ' . self::TOKEN . ' ', 'tujuan' => ' ' . self::TUJUAN, 'jenis' => ['blokir', 'harian']])
      ->assertSessionHas('threatwatch', 'Tersambung. Pesan uji sudah masuk ke Kanal Uji.');
    $kirim = $this->http->recorded()[0][0];
    $this->assertSame('https://api.telegram.org/bot' . self::TOKEN . '/sendMessage', $kirim->url());
    $this->assertSame([self::TUJUAN, 'HTML'], [$kirim['chat_id'], $kirim['parse_mode']]);

    $simpanan = DB::table('threatwatch_pengaturan')->where('kunci', 'telegram')->value('nilai') . File::get(Threatwatch::folder('telegram.json'));
    $this->assertStringNotContainsString(substr(self::TOKEN, 0, 20), $simpanan);
    $this->get('/threatwatch/notifikasi')->assertSee('Tersambung')->assertSee('Kanal Uji')->assertSee('…' . substr(self::TOKEN, -4))->assertDontSee(substr(self::TOKEN, 0, 20))->assertSee(self::TUJUAN);

    // Hanya pilihannya yang diubah: token lama dipakai terus, dan tidak ada pesan uji lagi.
    $this->post('/threatwatch/notifikasi', ['token' => '', 'tujuan' => self::TUJUAN, 'jenis' => ['usulan']])->assertSessionHas('threatwatch', 'Pilihan notifikasi disimpan.');
    $this->assertSame(['token' => self::TOKEN, 'tujuan' => self::TUJUAN, 'jenis' => ['usulan']], app(Telegram::class)->atur());
    $this->assertCount(1, $this->terkirim());
  }

  public function test_isian_yang_salah_ditolak_dan_token_tidak_masuk_session(): void
  {
    $this->sebagaiAdmin();
    $this->post('/threatwatch/notifikasi', ['token' => 'bukan-token', 'tujuan' => self::TUJUAN])->assertSessionHasErrors('token');
    $this->post('/threatwatch/notifikasi', ['token' => self::TOKEN, 'tujuan' => 'nama channel'])->assertSessionHasErrors('tujuan');
    $this->assertArrayNotHasKey('token', session()->getOldInput());
    $this->post('/threatwatch/notifikasi', ['token' => self::TOKEN, 'tujuan' => '@kanal_uji', 'jenis' => ['lain']])->assertSessionHasErrors('jenis.0');
    $this->assertFalse(app(Telegram::class)->siap());

    $this->post('/threatwatch/keluar');
    foreach (['', '/uji', '/putus'] as $alamat) {
      $this->post("/threatwatch/notifikasi$alamat")->assertNotFound();
    }
  }

  public function test_galat_telegram_dijelaskan(): void
  {
    $this->sebagaiAdmin();
    $this->sambungkan();
    foreach ([
      [[401, ['description' => 'Unauthorized']], 'Token botnya salah'],
      [[400, ['description' => 'Bad Request: chat not found']], 'diawali -100'],
      [[403, ['description' => "Forbidden: bot can't initiate conversation with a user"]], 'tekan Mulai'],
      [[403, ['description' => 'Forbidden: bot is not a member of the channel chat']], 'belum menjadi anggota'],
      [[400, ['description' => 'Bad Request: need administrator rights in the channel chat']], 'Jadikan admin'],
      [[429, ['description' => 'Too Many Requests: retry after 5']], 'menunggu sebentar'],
    ] as [$this->jawab, $pesan]) {
      $this->post('/threatwatch/notifikasi/uji');
      $this->assertStringContainsString($pesan, session('errors')->first('tujuan'));
      $this->get('/threatwatch/notifikasi')->assertSee('Gagal terkirim');
    }

    $this->jawab = [0];
    $this->post('/threatwatch/notifikasi/uji');
    $this->assertStringContainsString('tidak bisa menghubungi Telegram', session('errors')->first('tujuan'));
    $this->assertStringNotContainsString(self::TOKEN, session('errors')->first('tujuan'));
  }

  public function test_grup_yang_menjadi_supergrup_diikuti(): void
  {
    $this->sambungkan();
    $http = new Factory;
    $http->fake(fn (Request $r) => $r['chat_id'] === '-100999888777'
      ? $http->response(['ok' => true, 'result' => ['chat' => ['title' => 'Grup']]])
      : $http->response(['ok' => false, 'description' => 'upgraded', 'parameters' => ['migrate_to_chat_id' => -100999888777]], 400));
    $telegram = new Telegram(app(Pengaturan::class), $http);
    $this->assertNull($telegram->kirim('halo')['galat']);
    $this->assertSame('-100999888777', $telegram->atur()['tujuan']);
  }

  public function test_pesan_menyebut_domain_dari_app_url(): void
  {
    foreach (['https://www.contoh.go.id/' => 'Laravel|🌐 www.contoh.go.id', 'http://localhost:8002' => 'Laravel (lokal)|🌐 localhost:8002'] as $url => $harap) {
      config(['app.url' => $url]);
      foreach ([Notifikasi::tersambung(), ...array_map(Notifikasi::contoh(...), array_keys(Telegram::JENIS))] as $teks) {
        $this->assertStringContainsString(' · ' . str_replace('|', "\n", $harap) . "\n\n", $teks);
      }
    }
  }

  public function test_contoh_setiap_jenis_bisa_dicoba(): void
  {
    $this->sebagaiAdmin();
    $this->sambungkan([]);
    foreach (Telegram::JENIS as $jenis => [$nama]) {
      $this->post('/threatwatch/notifikasi/uji', ['jenis' => $jenis])->assertSessionHas('threatwatch', "Contoh \"$nama\" terkirim ke Kanal Uji.");
    }
    $this->assertCount(count(Telegram::JENIS), $this->terkirim());
    foreach ($this->terkirim() as $teks) {
      $this->assertStringContainsString('Percobaan', $teks);
      $this->assertSame(substr_count($teks, '<b>') + substr_count($teks, '<code>'), substr_count($teks, '</b>') + substr_count($teks, '</code>'));
      $this->assertDoesNotMatchRegularExpression('~<b>[^<]*<(b|code)>|<code>[^<]*<b>~', $teks); // Telegram menolak tebal di dalam kode
    }
    $this->assertStringContainsString('<code>203.0.113.7</code> 🇸🇬 Singapura', $this->terkirim()[0]);
  }

  public function test_ip_diblokir_dan_usulan_dikabarkan(): void
  {
    $this->sambungkan();
    foreach (['/.env', '/.git/config', '/.aws/config?<b>x</b>=1'] as $alamat) {
      $this->get($alamat, ['CF-IPCountry' => 'ID']);
    }
    [$teks] = $this->terkirim();
    $this->assertCount(1, $this->terkirim());
    $this->assertStringStartsWith("⚠️ <b>Usulan blokir</b> · Laravel (lokal)\n🌐 localhost\n\nIP: <code>36.85.1.2</code> 🇮🇩 Indonesia\nAlasan: <b>Cari file rahasia (.env, .git)</b>\nHalaman: <code>/.aws/config?", $teks);
    $this->assertStringNotContainsString('<b>x</b>', $teks);

    $this->lindungi();
    $this->dari('45.1.1.1');
    foreach (['/.env', '/.git/config', '/.aws/config', '/'] as $alamat) {
      $this->get($alamat)->assertForbidden();
    }
    $this->assertCount(2, $this->terkirim());
    $this->assertStringContainsString("<b>IP diblokir</b> · Laravel (lokal)\n🌐 localhost\n\nIP: <code>45.1.1.1</code>\n", $this->terkirim()[1]);
    $this->assertStringContainsString('Lama: <b>2 hari</b>, sampai ', $this->terkirim()[1]);

    app(DaftarBlokir::class)->blokir('45.1.1.2', 3600, 'Manual', 'manual', 'threatwatch');
    $this->get('/');
    $this->assertCount(2, $this->terkirim());
  }

  public function test_banyak_ip_digabung(): void
  {
    $this->sambungkan();
    $blokir = function (int $i) {
      $this->dari("45.2.0.$i")->post('/login', ['email' => 'administrator', 'password' => 'x'])->assertForbidden();
    };
    array_map($blokir, range(1, 15));
    $this->assertCount(3, $this->terkirim());
    $this->assertStringContainsString("Alasan: <b>Coba login nama terlarang: administrator</b>\nAkun: <code>administrator</code>\nHalaman: <code>/login</code>", $this->terkirim()[0]);

    $this->dari(self::TAMU)->get('/');
    $this->assertCount(3, $this->terkirim());
    $this->travel(11)->minutes();
    $this->get('/');
    $this->get('/');
    $this->assertCount(4, $this->terkirim());
    $this->assertStringStartsWith('🚫 <b>12 IP lagi diblokir</b> sejak 10.00 WITA', $this->terkirim()[3]);
    $this->assertStringContainsString("<code>45.2.0.4</code> Coba login nama terlarang", $this->terkirim()[3]);
    $this->assertStringContainsString('dan <b>2 lainnya</b>', $this->terkirim()[3]);
  }

  public function test_login_mencurigakan(): void
  {
    $this->sambungkan(['login']);
    config(['threatwatch.tahan_login' => false, 'threatwatch.aturan.gagal_login' => 10]);
    $this->akun();
    $masuk = fn (string $sandi) => $this->post('/login', ['email' => 'budi@contoh.go.id', 'password' => $sandi]);

    $masuk('salah');
    $masuk('salah');
    $masuk('rahasia-benar');
    $this->assertSame([], $this->terkirim());
    array_map($masuk, [...array_fill(0, 5, 'salah'), 'rahasia-benar', 'rahasia-benar']);
    $this->assertCount(1, $this->terkirim());
    $this->assertStringContainsString("Login berhasil setelah 5 kali salah sandi</b> · Laravel (lokal)\n🌐 localhost\n\nAkun: <code>budi@contoh.go.id</code>\nIP: <code>36.85.1.2</code>", $this->terkirim()[0]);

    $sandi = Akun::buat();
    $dasbor = fn (string $ip) => $this->dari($ip)->post(TautanMasuk::alamat(), ['username' => 'threatwatch', 'password' => $sandi]);
    $dasbor('36.85.1.3');
    $dasbor('36.85.1.3');
    $dasbor('36.85.1.4');
    $this->assertCount(3, $this->terkirim());
    $this->assertStringContainsString('Login dasbor Threatwatch dari IP baru', $this->terkirim()[2]);
    $this->assertStringNotContainsString(basename(TautanMasuk::alamat()), implode($this->terkirim()));
  }

  public function test_perubahan_pengaturan_dan_pemindahan_dikabarkan(): void
  {
    $sandi = $this->sebagaiAdmin();
    $this->sambungkan(['pengaturan']);
    $aturan = ['mode' => 'lindungi', 'serangan' => 3, 'lama_blokir' => 172800, 'banyak_404' => 30, 'permintaan_per_menit' => 240, 'gagal_login' => 10, 'lama_blokir_login' => 86400, 'lama_blokir_link' => 86400, 'lama_blokir_luar' => 86400, 'lama_ingat' => 2592000];
    $this->post('/threatwatch/pengaturan', $aturan)->assertSessionHasNoErrors();
    $this->post('/threatwatch/pengaturan', $aturan);
    $this->post('/threatwatch/link');
    $this->post('/threatwatch/sandi', ['sandi_sekarang' => $sandi, 'sandi_baru' => 'sandi-baru-panjang', 'sandi_baru_confirmation' => 'sandi-baru-panjang'])->assertSessionHasNoErrors();
    $this->artisan('threatwatch:password')->assertSuccessful();
    $semua = $this->terkirim();
    $this->assertCount(4, $semua);
    $this->assertStringContainsString("Mode diganti ke Lindungi</b> · Laravel (lokal)\n🌐 localhost\n\nSerangan langsung ditolak, dan IP yang mengulanginya diblokir.\nOleh: <b>threatwatch</b> dari <code>36.85.1.2</code>", $semua[0]);
    $this->assertStringContainsString('Link login dasbor diganti', $semua[1]);
    $this->assertStringContainsString('Sandi dasbor diganti', $semua[2]);
    $this->assertStringContainsString('Oleh: <b>terminal server</b>', $semua[3]);
    $this->assertStringNotContainsString('sandi-baru-panjang', implode($semua));
  }

  public function test_tujuan_lama_diberi_tahu_saat_dipindahkan_dan_diputuskan(): void
  {
    $this->sebagaiAdmin();
    $this->sambungkan();
    $this->post('/threatwatch/notifikasi', ['tujuan' => '@kanal_lain', 'jenis' => ['pengaturan']]);
    $this->post('/threatwatch/notifikasi/putus')->assertSessionHas('threatwatch');
    $this->assertSame([self::TUJUAN, '@kanal_lain', '@kanal_lain'], $this->http->recorded()->map(fn ($r) => $r[0]['chat_id'])->all());
    $this->assertStringContainsString('Notifikasi dipindahkan', $this->terkirim()[0]);
    $this->assertStringContainsString('diputuskan', $this->terkirim()[2]);
    $this->assertSame(['token' => '', 'tujuan' => '', 'jenis' => array_keys(Telegram::JENIS)], app(Telegram::class)->atur());
    $this->get('/.env');
    $this->assertCount(3, $this->terkirim());
  }

  public function test_telegram_mati_pesannya_dicoba_lagi(): void
  {
    $this->sambungkan(['blokir']);
    $this->jawab = [502, []];
    $this->dari('45.3.0.1')->post('/login', ['email' => 'root', 'password' => 'x'])->assertForbidden();
    $this->dari('45.3.0.2')->post('/login', ['email' => 'root', 'password' => 'x'])->assertForbidden();
    $this->assertCount(1, $this->terkirim());

    $this->jawab = null;
    $this->dari(self::TAMU)->get('/')->assertOk();
    $this->assertCount(1, $this->terkirim());
    $this->travel(6)->minutes();
    $this->get('/')->assertOk();
    $this->get('/')->assertOk();
    $this->assertCount(3, $this->terkirim());
    $this->assertStringContainsString('45.3.0.1', $this->terkirim()[1]);
    $this->assertStringContainsString('45.3.0.2', $this->terkirim()[2]);
  }

  public function test_ringkasan_harian_sekali_setelah_jam_tujuh(): void
  {
    $this->sambungkan();
    $this->get('/');
    $this->assertSame([], $this->terkirim());
    foreach (['serangan', 'serangan', 'login_gagal', 'tidak_ada'] as $jenis) {
      Kunjungan::create(['waktu' => now(), 'ip' => '45.4.0.1', 'jaring' => '45.4.0.1', 'negara' => 'GB', 'metode' => 'GET', 'alamat' => '/x', 'status' => 404, 'jenis' => $jenis]);
    }

    $this->travelTo(now('Asia/Makassar')->addDay()->setTime(6, 59));
    $this->get('/');
    $this->assertSame([], $this->terkirim());
    $this->travel(2)->minutes();
    $this->get('/');
    $this->get('/');
    $this->assertCount(1, $this->terkirim());
    $this->assertStringContainsString("Serangan: <b>2</b>\nLogin gagal: <b>1</b>\nAlamat tidak ditemukan: <b>1</b>\nIP diblokir otomatis: <b>0</b>", $this->terkirim()[0]);
    $this->assertStringContainsString("<code>45.4.0.1</code> 🇬🇧 Inggris Raya, <b>3 kali</b>", $this->terkirim()[0]);
  }

  public function test_tanpa_telegram_tidak_ada_yang_dikirim(): void
  {
    $this->lindungi();
    foreach (['/.env', '/.git/config', '/.aws/config', '/'] as $alamat) {
      $this->get($alamat)->assertForbidden();
    }
    $this->assertSame([], $this->terkirim());
    $this->assertFileDoesNotExist(Threatwatch::folder('telegram.json'));
  }
}
