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

  /** Grup bertopik tiruan: nomor topik => namanya. null = channel, yang tidak punya topik. */
  private ?array $topik = null;

  private bool $bolehKelola = true;

  protected function setUp(): void
  {
    parent::setUp();
    $this->withoutMiddleware([\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class]);
    $this->travelTo(now()->setTimezone('Asia/Makassar')->setTime(10, 0));
    $this->http = new Factory;
    $this->http->fake(fn (Request $r) => match (true) {
      $this->jawab === null => $this->telegram(basename($r->url()), $r->data()),
      $this->jawab === [0] => throw new ConnectionException('cURL error 6 for ' . $r->url()),
      default => $this->http->response(['ok' => false] + $this->jawab[1], $this->jawab[0]),
    });
    $this->app->bind(Telegram::class, fn ($app) => new Telegram($app->make(Pengaturan::class), $this->http));
  }

  private function telegram(string $metode, array $isi)
  {
    $tolak = fn (string $sebab) => $this->http->response(['ok' => false, 'description' => "Bad Request: $sebab"], 400);
    $terima = fn (array $hasil) => $this->http->response(['ok' => true, 'result' => $hasil]);
    if ($metode === 'getChat') {
      return $terima(['title' => 'Kanal Uji'] + ($this->topik === null ? [] : ['is_forum' => true]));
    }
    if ($metode === 'createForumTopic') {
      if (! $this->bolehKelola) {
        return $tolak('not enough rights to create a topic');
      }
      $this->topik[$nomor = max([10, ...array_keys($this->topik)]) + 1] = $isi['name'];

      return $terima(['message_thread_id' => $nomor, 'name' => $isi['name']]);
    }

    return isset($isi['message_thread_id']) && ! isset($this->topik[$isi['message_thread_id']]) ? $tolak('message thread not found') : $terima(['chat' => ['title' => 'Kanal Uji']]);
  }

  /** @return list<array> isi permintaan ke satu metode Bot API */
  private function diminta(string $metode): array
  {
    return $this->http->recorded()->map(fn ($r) => $r[0])->filter(fn (Request $r) => basename($r->url()) === $metode)->map(fn (Request $r) => $r->data())->values()->all();
  }

  private function sambungkan(array $jenis = ['blokir', 'usulan', 'login', 'pengaturan', 'harian']): void
  {
    app(Telegram::class)->simpan(['token' => self::TOKEN, 'tujuan' => self::TUJUAN, 'jenis' => $jenis]);
    app(Notifikasi::class)->mulaiUlang();
  }

  /** @return list<string> isi semua pesan yang dikirim sejauh ini */
  private function terkirim(): array
  {
    return array_column($this->diminta('sendMessage'), 'text');
  }

  public function test_menyimpan_mengirim_uji_dan_token_tidak_pernah_terbaca(): void
  {
    $this->sebagaiAdmin();
    $this->get('/threatwatch/notifikasi')->assertOk()->assertSee('Belum diatur')->assertSee('Cara menyiapkan');
    $this->post('/threatwatch/notifikasi/uji')->assertSessionHasErrors('token');
    $this->assertSame([], $this->terkirim());

    $this->post('/threatwatch/notifikasi', ['token' => ' ' . self::TOKEN . ' ', 'tujuan' => ' ' . self::TUJUAN, 'jenis' => ['blokir', 'harian']])
      ->assertSessionHas('threatwatch', 'Tersambung. Pesan uji sudah masuk ke Kanal Uji.');
    $kirim = $this->http->recorded()->last()[0];
    $this->assertSame('https://api.telegram.org/bot' . self::TOKEN . '/sendMessage', $kirim->url());
    $this->assertSame([self::TUJUAN, 'HTML'], [$kirim['chat_id'], $kirim['parse_mode']]);

    $simpanan = DB::table('threatwatch_pengaturan')->where('kunci', 'telegram')->value('nilai') . File::get(Threatwatch::folder('telegram.json'));
    $this->assertStringNotContainsString(substr(self::TOKEN, 0, 20), $simpanan);
    $this->get('/threatwatch/notifikasi')->assertSee('Tersambung')->assertSee('Kanal Uji')->assertSee('…' . substr(self::TOKEN, -4))->assertDontSee(substr(self::TOKEN, 0, 20))->assertSee(self::TUJUAN);

    // Hanya pilihannya yang diubah: token lama dipakai terus, dan tidak ada pesan uji lagi.
    $this->post('/threatwatch/notifikasi', ['token' => '', 'tujuan' => self::TUJUAN, 'jenis' => ['usulan']])->assertSessionHas('threatwatch', 'Pilihan notifikasi disimpan.');
    $this->assertSame(['token' => self::TOKEN, 'tujuan' => self::TUJUAN, 'topik' => null, 'jenis' => ['usulan']], app(Telegram::class)->atur());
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
    $this->assertNull($telegram->atur()['topik']);
  }

  public function test_grup_biasa_yang_dinyalakan_topiknya_langsung_mendapat_topik(): void
  {
    $this->sambungkan();
    $http = new Factory;
    $http->fake(fn (Request $r) => match (true) {
      $r['chat_id'] !== '-100999888777' => $http->response(['ok' => false, 'description' => 'upgraded', 'parameters' => ['migrate_to_chat_id' => -100999888777]], 400),
      str_ends_with($r->url(), 'getChat') => $http->response(['ok' => true, 'result' => ['is_forum' => true]]),
      str_ends_with($r->url(), 'createForumTopic') => $http->response(['ok' => true, 'result' => ['message_thread_id' => 8]]),
      default => $http->response(['ok' => true, 'result' => ['chat' => ['title' => 'Grup']]]),
    });
    $telegram = new Telegram(app(Pengaturan::class), $http);
    $this->assertSame('Grup, di topik situs ini', $telegram->kirim('halo')['nama']);
    $this->assertSame(['-100999888777', 8], [$telegram->atur()['tujuan'], $telegram->atur()['topik']]);
    $this->assertSame(8, $http->recorded()->last()[0]['message_thread_id']);
  }

  public function test_link_telegram_dibaca(): void
  {
    foreach ([
      '-1001234567890' => ['-1001234567890', null], ' @kanal_uji ' => ['@kanal_uji', null],
      'https://t.me/c/1234567890/15' => ['-1001234567890', 15], 't.me/c/1234567890/15/?single' => ['-1001234567890', 15],
      'https://t.me/c/1234567890/15/99' => ['-1001234567890', null], 'https://t.me/c/1234567890/1' => ['-1001234567890', null],
      'https://t.me/c/1234567890' => ['-1001234567890', null], 'http://t.me/grup_uji/7' => ['@grup_uji', 7],
    ] as $isian => [$tujuan, $topik]) {
      $this->assertMatchesRegularExpression('~^\s*(' . Telegram::POLA_TUJUAN . ')\s*$~', $isian);
      $this->assertSame(['tujuan' => $tujuan, 'topik' => $topik], Telegram::baca($isian), $isian);
    }
    foreach (['https://t.me/+AbCdEf123456', 'https://t.me/joinchat/AbCdEf', 'https://contoh.test/c/1234567890/5', 'https://t.me/c/123/4/5/6', '123'] as $isian) {
      $this->assertDoesNotMatchRegularExpression('~^\s*(' . Telegram::POLA_TUJUAN . ')\s*$~', $isian);
    }
  }

  public function test_tiap_situs_mendapat_topiknya_sendiri_di_satu_grup(): void
  {
    $this->sebagaiAdmin();
    $this->topik = [];
    $isian = ['token' => self::TOKEN, 'tujuan' => 'https://t.me/c/1234567890/1/5', 'jenis' => ['blokir', 'pengaturan']];
    config(['app.url' => 'https://satu.contoh.id']);
    $this->post('/threatwatch/notifikasi', $isian)->assertSessionHas('threatwatch', 'Tersambung. Pesan uji sudah masuk ke Kanal Uji, di topik situs ini.');
    $this->assertSame([11 => 'satu.contoh.id'], $this->topik);
    $this->get('/threatwatch/notifikasi')->assertSee('value="' . self::TUJUAN . '"', false)->assertSee('Kanal Uji, di topik situs ini');

    // Disimpan lagi, ganti token, dan notifikasi biasa: topiknya tetap yang itu.
    $this->post('/threatwatch/notifikasi', ['token' => '', 'tujuan' => self::TUJUAN] + $isian)->assertSessionHas('threatwatch', 'Pilihan notifikasi disimpan.');
    $this->post('/threatwatch/notifikasi', ['token' => self::TOKEN . '-baru', 'tujuan' => self::TUJUAN] + $isian)->assertSessionHasNoErrors();
    $this->post('/threatwatch/notifikasi/uji')->assertSessionHasNoErrors();
    $this->lindungi();
    $this->dari('45.5.0.1')->post('/login', ['email' => 'root', 'password' => 'x'])->assertForbidden();
    $this->assertCount(1, $this->topik);
    $this->assertSame([11], array_values(array_unique(array_column($this->diminta('sendMessage'), 'message_thread_id'))));
    $this->assertCount(count($this->terkirim()), array_column($this->diminta('sendMessage'), 'message_thread_id'), 'tidak ada yang ke General');

    // Situs kedua, bot dan grup yang sama.
    app(Telegram::class)->simpan(null);
    config(['app.url' => 'https://dua.contoh.id:8080']);
    $this->dari(self::TAMU)->post('/threatwatch/notifikasi', $isian)->assertSessionHasNoErrors();
    $this->assertSame([11 => 'satu.contoh.id', 12 => 'dua.contoh.id:8080'], $this->topik);
    $this->assertSame(12, last($this->diminta('sendMessage'))['message_thread_id']);

    // Disambung lagi ke topik yang sudah ada lewat linknya, dan pamitnya masuk ke topik yang ditinggalkan.
    $this->post('/threatwatch/notifikasi', ['tujuan' => 'https://t.me/c/1234567890/11'] + $isian)->assertSessionHasNoErrors();
    $this->assertCount(2, $this->topik);
    $this->assertSame([12, 11], array_column(array_slice($this->diminta('sendMessage'), -2), 'message_thread_id'));
    $this->assertStringContainsString('Notifikasi dipindahkan', array_slice($this->terkirim(), -2)[0]);
  }

  public function test_channel_tidak_diberi_topik(): void
  {
    $this->sebagaiAdmin();
    $this->post('/threatwatch/notifikasi', ['token' => self::TOKEN, 'tujuan' => 'https://t.me/c/1234567890/57', 'jenis' => []]) // 57 = nomor pesannya
      ->assertSessionHas('threatwatch', 'Tersambung. Pesan uji sudah masuk ke Kanal Uji.');
    $this->assertSame([[], null], [$this->diminta('createForumTopic'), app(Telegram::class)->atur()['topik']]);
    $this->assertArrayNotHasKey('message_thread_id', $this->diminta('sendMessage')[0]);
  }

  public function test_topik_tanpa_izin_dan_yang_terhapus(): void
  {
    $this->sebagaiAdmin();
    [$this->topik, $this->bolehKelola] = [[], false];
    $this->post('/threatwatch/notifikasi', ['token' => self::TOKEN, 'tujuan' => self::TUJUAN, 'jenis' => ['blokir']]);
    $this->assertStringContainsString('masuk ke Kanal Uji. Topik untuk situs ini belum bisa dibuat. Jadikan bot admin grup dengan izin Kelola topik', session('errors')->first('tujuan'));
    $this->assertArrayNotHasKey('message_thread_id', $this->diminta('sendMessage')[0]);

    $this->bolehKelola = true;
    $this->post('/threatwatch/notifikasi/uji')->assertSessionHas('threatwatch', 'Pesan uji terkirim ke Kanal Uji, di topik situs ini.');
    $this->assertSame([11 => 'localhost'], $this->topik);

    // Dihapus di Telegram: dibuatkan lagi oleh notifikasi berikutnya, dan pesannya tidak hilang.
    $this->topik = [20 => 'milik situs lain'];
    $hasil = app(Telegram::class)->kirim('halo', senyap: true);
    $this->assertSame([null, 21, 21], [$hasil['galat'], app(Telegram::class)->atur()['topik'], last($this->diminta('sendMessage'))['message_thread_id']]);
    $this->assertTrue(last($this->diminta('sendMessage'))['disable_notification']);

    // Dihapus, dan izinnya sudah dicabut: masuk ke General.
    [$this->topik, $this->bolehKelola] = [[], false];
    $this->assertNull(app(Telegram::class)->kirim('halo')['galat']);
    $this->assertArrayNotHasKey('message_thread_id', last($this->diminta('sendMessage')));

    $this->jawab = [400, ['description' => 'Bad Request: TOPIC_CLOSED']];
    $this->assertStringContainsString('ditutup di Telegram', app(Telegram::class)->kirim('halo')['galat']);
  }

  public function test_yang_rutin_tanpa_bunyi(): void
  {
    $this->sebagaiAdmin();
    $this->sambungkan();
    $bunyi = fn () => array_map(fn ($p) => ! ($p['disable_notification'] ?? false), $this->diminta('sendMessage'));
    foreach (array_keys(Telegram::JENIS) as $jenis) {
      $this->post('/threatwatch/notifikasi/uji', ['jenis' => $jenis]);
    }
    $this->assertSame(['blokir' => false, 'usulan' => false, 'login' => true, 'pengaturan' => true, 'harian' => false, 'pemeriksaan' => true], array_combine(array_keys(Telegram::JENIS), $bunyi()));
    $this->assertSame(3, substr_count($this->get('/threatwatch/notifikasi')->getContent(), 'Tanpa bunyi.'));

    // Yang sungguhan: tiga satu per satu, lalu gabungannya, lalu perubahan pengaturan dan ringkasan harian.
    $awal = count($bunyi());
    foreach (range(1, 5) as $i) {
      $this->dari("45.6.0.$i")->post('/login', ['email' => 'root', 'password' => 'x'])->assertForbidden();
    }
    $this->travel(11)->minutes();
    $this->dari(self::TAMU)->get('/');
    app(Notifikasi::class)->pengaturan('Mode diganti', 'x', 'budi');
    app(Notifikasi::class)->kirim();
    $this->travelTo(now('Asia/Makassar')->addDay()->setTime(7, 1));
    $this->get('/');
    $this->assertSame([false, false, false, false, true, false], array_slice($bunyi(), $awal));
    $this->assertStringContainsString('Ringkasan', last($this->terkirim()));
  }

  public function test_antrean_dari_versi_lama_tetap_terkirim(): void
  {
    $this->sambungkan();
    $berkas = Threatwatch::folder('telegram.json');
    File::put($berkas, json_encode(['antre' => ['pesan lama', ['teks' => 'pesan baru']]] + json_decode(File::get($berkas), true)));
    $this->get('/');
    $this->assertSame(['pesan lama', 'pesan baru'], $this->terkirim());
    $this->assertSame([false, true], array_map(fn ($p) => $p['disable_notification'] ?? false, $this->diminta('sendMessage')));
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

  public function test_akun_yang_ditebak_dikabarkan_sekali_saja(): void
  {
    $this->sambungkan(['login']);
    $this->akun();
    $tebak = function (string $email, int $kali) {
      foreach (range(1, $kali) as $ke) {
        $this->dari("36.90.1.$ke")->post('/login', ['email' => $email, 'password' => 'salah']);
      }
    };
    $tebak('tidakada@contoh.go.id', 14);
    $tebak('budi@contoh.go.id', 10);
    $this->assertSame([], $this->terkirim());
    $tebak('budi@contoh.go.id', 14);
    $this->assertCount(1, $this->terkirim());
    $this->assertStringContainsString("Akun sedang ditebak</b> · Laravel (lokal)\n🌐 localhost\n\nAkun: <code>budi@contoh.go.id</code>\nGagal login: <b>10 kali dari 10 IP</b> dalam 1 jam\n\nUntuk sementara", $this->terkirim()[0]);

    $this->travel(5)->hours();
    $tebak('budi@contoh.go.id', 12);
    $this->assertCount(1, $this->terkirim());
    $this->travel(2)->hours();
    $tebak('budi@contoh.go.id', 12);
    $this->assertCount(2, $this->terkirim());
  }

  public function test_perubahan_pengaturan_dan_pemindahan_dikabarkan(): void
  {
    $sandi = $this->sebagaiAdmin();
    $this->sambungkan(['pengaturan']);
    $aturan = ['mode' => 'lindungi', 'serangan' => 3, 'lama_blokir' => 172800, 'banyak_404' => 30, 'permintaan_per_menit' => 240, 'gagal_login' => 10, 'gagal_akun' => 10, 'lama_blokir_login' => 86400, 'lama_blokir_link' => 86400, 'lama_blokir_luar' => 86400, 'lama_ingat' => 2592000];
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
    $this->assertSame([self::TUJUAN, '@kanal_lain', '@kanal_lain'], array_column($this->diminta('sendMessage'), 'chat_id'));
    $this->assertStringContainsString('Notifikasi dipindahkan', $this->terkirim()[0]);
    $this->assertStringContainsString('diputuskan', $this->terkirim()[2]);
    $this->assertSame(['token' => '', 'tujuan' => '', 'topik' => null, 'jenis' => array_keys(Telegram::JENIS)], app(Telegram::class)->atur());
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
