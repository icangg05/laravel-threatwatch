<?php

namespace Threatwatch;

use Carbon\CarbonInterface;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;
use Throwable;

/**
 * Notifikasi Telegram. Kejadiannya dikumpulkan selama permintaan berjalan dan baru dikirim setelah halaman sampai ke
 * pengunjung (Penjaga::terminate). Antrean, jeda, dan ringkasan harian diingat di satu berkas JSON: tidak perlu cron,
 * dan bila Telegram sedang mati pesannya dicoba lagi oleh kunjungan berikutnya.
 */
final class Notifikasi
{
  /** Tiga IP pertama dikirim satu per satu; berikutnya digabung, paling sering satu pesan per 10 menit. */
  private const LANGSUNG = 3;

  private const JEDA = 600;

  private const COBA_LAGI = 300;

  private const JAM_RINGKASAN = 7;

  private const KOSONG = ['antre' => [], 'tunda' => [], 'tunda_sejak' => 0, 'langsung' => [], 'coba_lagi' => 0, 'harian' => '', 'galat' => null, 'terkirim' => null, 'nama' => null];

  /** @var list<array{jenis: string, ip: string, alasan: string, lama: ?string}> */
  private array $ip = [];

  /** @var list<string> yang penting, jadi berbunyi */
  private array $pesan = [];

  public function __construct(private Telegram $telegram) {}

  /** Sebuah IP baru saja diblokir otomatis ("blokir") atau diusulkan ("usulan"). */
  public function ip(string $jenis, Blokir $b): void
  {
    if ($this->telegram->mau($jenis)) {
      $this->ip[] = ['jenis' => $jenis, 'ip' => $b->nama(), 'alasan' => (string) $b->alasan, 'lama' => $jenis === 'blokir' ? self::lama($b->sampai) : null];
    }
  }

  /** Login berhasil yang patut dicurigai: didahului banyak salah sandi, atau ke dasbor ini dari jaringan yang belum dikenal. */
  public function login(Kunjungan $k): void
  {
    if (! $this->telegram->mau('login')) {
      return;
    }

    $sejaringan = fn (string $jenis) => Kunjungan::where('jaring', $k->jaring)->where('jenis', $jenis)->where('id', '<', $k->id);
    $gagal = $sejaringan('login_gagal')->where('waktu', '>=', now()->subHour())
      ->where('id', '>', (int) $sejaringan('login_berhasil')->max('id'))->count();
    $batas = max(2, min(5, (int) app(Pengaturan::class)->ambil('gagal_login') - 1));

    if ($gagal >= $batas) {
      $this->pesan[] = self::tulisLogin($k, "Login berhasil setelah $gagal kali salah sandi", 'Bila yang masuk bukan pemiliknya, <b>segera ganti sandi akun ini</b>.');
    } elseif ($k->aturan === Kunjungan::LOGIN_DASBOR && ! $sejaringan('login_berhasil')->where('aturan', Kunjungan::LOGIN_DASBOR)->exists()) {
      $this->pesan[] = self::tulisLogin($k, 'Login dasbor Threatwatch dari IP baru', 'Bila ini bukan Anda, <b>segera ganti sandi dasbornya</b>.');
    }
  }

  /** Sebuah akun sedang ditebak dari banyak IP (PenjagaAkun). Hanya untuk nama yang memang ada akunnya. */
  public function akun(string $nama, int $kali, int $jaringan): void
  {
    if ($this->telegram->mau('login')) {
      $this->pesan[] = self::baris(
        '🎯 <b>Akun sedang ditebak</b> · ' . self::situs() . "\n",
        'Akun: ' . self::kode($nama),
        "Gagal login: <b>$kali kali dari $jaringan IP</b> dalam 1 jam",
        "\nUntuk sementara akun ini hanya bisa dibuka dari perangkat atau jaringan yang pernah berhasil login. <b>Pastikan sandinya kuat</b> dan tidak dipakai di tempat lain.",
      );
    }
  }

  /** Pengaturan keamanan berubah. $oleh: "threatwatch dari 203.0.113.7", atau "terminal server". */
  public function pengaturan(string $judul, string $isi, string $oleh): void
  {
    if ($this->telegram->mau('pengaturan')) {
      $this->pesan[] = self::tulisPengaturan($judul, $isi, $oleh);
    }
  }

  /**
   * Temuan baru dari pemeriksaan berkas dan paket.
   *
   * @param  list<array{berkas: string, jenis: string}>  $bahaya
   * @param  int  $berubah  jumlah berkas kode yang berubah
   * @param  list<string>  $paket  paket yang baru diketahui punya celah tingkat tinggi
   */
  public function pemeriksaan(array $bahaya, int $berubah, array $paket): void
  {
    if ($this->telegram->mau('pemeriksaan')) {
      $this->pesan[] = self::tulisPemeriksaan($bahaya, $berubah, $paket);
    }
  }

  /** Kirim yang terkumpul, yang tertunda, dan ringkasan harian bila sudah waktunya. */
  public function kirim(?Kunjungan $k = null): void
  {
    [$ip, $pesan, $this->ip, $this->pesan] = [$this->ip, $this->pesan, [], []];
    if (! $this->telegram->siap() || (! $ip && ! $pesan && ! $this->jatuhTempo(self::keadaan()))) {
      return;
    }

    // Diambil dari antrean di bawah kunci, lalu dikirim di luarnya: dua permintaan bersamaan tidak mengirim pesan yang sama.
    $harian = false;
    $ambil = $this->ubah(function (array &$s) use ($ip, $pesan, $k, &$harian) {
      $kini = now()->getTimestamp();
      $s['langsung'] = array_values(array_filter($s['langsung'], fn ($waktu) => $waktu > $kini - self::JEDA));
      foreach ($ip as $satu) {
        if ($s['tunda'] === [] && count($s['langsung']) < self::LANGSUNG) {
          $s['langsung'][] = $kini;
          $s['antre'][] = self::senyap(self::tulisIp($satu, $k));
        } else {
          $s['tunda_sejak'] = $s['tunda'] === [] ? $kini : $s['tunda_sejak'];
          $s['tunda'] = array_slice([...$s['tunda'], $satu], -500);
        }
      }
      if ($s['tunda'] !== [] && $kini - $s['tunda_sejak'] >= self::JEDA) {
        array_push($s['antre'], ...array_map(self::senyap(...), self::tulisGabungan($s['tunda'], $s['tunda_sejak'])));
        $s['tunda'] = [];
      }
      if ($this->waktunyaRingkasan($s)) {
        [$harian, $s['harian']] = [true, self::hariIni()];
      }
      $s['antre'] = array_slice([...$s['antre'], ...$pesan], -30);

      return $kini < $s['coba_lagi'] ? [] : array_splice($s['antre'], 0, 5);
    }) ?? [];

    if ($harian) {
      $ambil[] = self::senyap($this->ringkasan());
    }
    foreach ($ambil as $i => $satu) {
      $hasil = is_array($satu) ? $this->telegram->kirim($satu['teks'], senyap: true) : $this->telegram->kirim($satu);
      if ($this->ingat($hasil, array_slice($ambil, $i))) {
        break;
      }
    }
  }

  /**
   * Catat hasil sebuah kiriman untuk ditampilkan di dasbor.
   *
   * @param  array{galat: ?string, ulang: bool, nama: ?string}  $hasil
   * @param  list<string|array{teks: string}>  $sisa  pesan yang dikembalikan ke antrean bila gangguannya sementara
   * @return bool gangguannya sementara
   */
  public function ingat(array $hasil, array $sisa = []): bool
  {
    $this->ubah(function (array &$s) use ($hasil, $sisa) {
      $kini = now()->getTimestamp();
      $s['galat'] = $hasil['galat'];
      if ($hasil['galat'] === null) {
        [$s['terkirim'], $s['nama'], $s['coba_lagi']] = [$kini, $hasil['nama'], 0];
      } elseif ($hasil['ulang'] && $sisa !== []) {
        [$s['antre'], $s['coba_lagi']] = [array_slice([...$sisa, ...$s['antre']], -30), $kini + self::COBA_LAGI];
      }
    });

    return $hasil['ulang'];
  }

  /** Token atau tujuannya diganti: antrean lama dibuang, dan ringkasan pertama dikirim besok. */
  public function mulaiUlang(): void
  {
    $this->ubah(function (array &$s) {
      $s = ['harian' => self::hariIni()] + self::KOSONG;
    });
  }

  /** @return array{galat: ?string, terkirim: ?int, nama: ?string, ...} */
  public static function keadaan(): array
  {
    $berkas = Threatwatch::folder('telegram.json');

    return (is_file($berkas) ? (array) json_decode((string) @file_get_contents($berkas), true) : []) + self::KOSONG;
  }

  public static function tersambung(): string
  {
    return '✅ <b>Telegram tersambung</b> · ' . self::situs() . "\n\nNotifikasi keamanan situs ini akan masuk ke sini.";
  }

  /** Contoh sebuah jenis notifikasi, untuk tombol Coba di dasbor. */
  public static function contoh(string $jenis): string
  {
    $k = new Kunjungan(['ip' => '203.0.113.7', 'negara' => 'SG', 'metode' => 'POST', 'alamat' => '/kontak', 'pengguna' => null, 'agen' => 'Mozilla/5.0 (Windows NT 10.0) Chrome/143.0']);
    $sandi = (clone $k)->fill(['pengguna' => 'budi@contoh.id']);

    return "🧪 <i>Percobaan, bukan kejadian sungguhan</i>\n\n" . match ($jenis) {
      'blokir' => self::tulisIp(['jenis' => 'blokir', 'ip' => $k->ip, 'alasan' => Detektor::LABEL['sqli'], 'lama' => self::lama(now()->addDays(2))], $k),
      'usulan' => self::tulisIp(['jenis' => 'usulan', 'ip' => $k->ip, 'alasan' => Detektor::LABEL['wordpress'], 'lama' => null], (clone $k)->fill(['alamat' => '/wp-login.php'])),
      'login' => self::tulisLogin($sandi, 'Login berhasil setelah 5 kali salah sandi', 'Bila yang masuk bukan pemiliknya, <b>segera ganti sandi akun ini</b>.'),
      'pengaturan' => self::tulisPengaturan('Mode diganti ke Pantau', 'Serangan hanya dicatat dan diusulkan, tidak lagi diblokir sendiri.', 'threatwatch dari 203.0.113.7'),
      'harian' => self::tulisRingkasan(now(config('threatwatch.zona_waktu'))->subDay(), ['serangan' => 24, 'login_gagal' => 6, 'tidak_ada' => 118], 3, 2, [new Kunjungan(['ip' => $k->ip, 'negara' => 'SG', 'n' => 17])]),
      'pemeriksaan' => self::tulisPemeriksaan([['berkas' => 'storage/app/public/foto/gambar.php', 'jenis' => 'unggahan']], 4, ['contoh/paket']),
    };
  }

  /** Di antrean, pesan yang berbunyi cukup teksnya saja; yang tanpa bunyi dibungkus. @return array{teks: string} */
  private static function senyap(string $teks): array
  {
    return ['teks' => $teks];
  }

  // --- waktu dan keadaan

  private function jatuhTempo(array $s): bool
  {
    $kini = now()->getTimestamp();

    return ($s['tunda'] !== [] && $kini - $s['tunda_sejak'] >= self::JEDA)
      || ($s['antre'] !== [] && $kini >= $s['coba_lagi'])
      || $this->waktunyaRingkasan($s);
  }

  private function waktunyaRingkasan(array $s): bool
  {
    return $s['harian'] !== self::hariIni() && now(config('threatwatch.zona_waktu'))->hour >= self::JAM_RINGKASAN && $this->telegram->mau('harian');
  }

  private static function hariIni(): string
  {
    return now(config('threatwatch.zona_waktu'))->toDateString();
  }

  /** Baca, ubah, dan tulis keadaannya di bawah kunci. null bila berkasnya tidak bisa dibuka. */
  private function ubah(callable $kerja): mixed
  {
    Threatwatch::siapkan();
    if (! $f = @fopen(Threatwatch::folder('telegram.json'), 'c+')) {
      return null;
    }

    try {
      flock($f, LOCK_EX);
      $s = (array) json_decode((string) stream_get_contents($f), true) + self::KOSONG;
      $hasil = $kerja($s);
      $isi = json_encode($s, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
      rewind($f);
      ftruncate($f, 0);
      fwrite($f, $isi);

      return $hasil;
    } finally {
      flock($f, LOCK_UN);
      fclose($f);
    }
  }

  private function ringkasan(): string
  {
    $kemarin = now(config('threatwatch.zona_waktu'))->subDay();
    $rentang = array_map(fn ($t) => $t->setTimezone(config('app.timezone')), [$kemarin->copy()->startOfDay(), $kemarin->copy()->endOfDay()]);
    try {
      return self::tulisRingkasan(
        $kemarin,
        Kunjungan::whereBetween('waktu', $rentang)->selectRaw('jenis, count(*) as n')->groupBy('jenis')->pluck('n', 'jenis')->all(),
        Blokir::where('usulan', false)->where('sumber', '!=', 'manual')->whereBetween('dibuat_pada', $rentang)->count(),
        Blokir::where('usulan', true)->whereNull('dilepas_pada')->where('dibuat_pada', '>=', now()->subDays(7))->count(),
        Kunjungan::whereBetween('waktu', $rentang)->whereIn('jenis', ['serangan', 'login_gagal'])
          ->selectRaw('max(ip) as ip, max(negara) as negara, count(*) as n')->groupBy('jaring')->orderByDesc('n')->limit(3)->get()->all(),
        Pemeriksa::jumlah(),
      );
    } catch (Throwable) {
      return '📊 <b>Ringkasan harian</b> · ' . self::situs() . "\n\nCatatannya belum bisa dibaca. Periksa database situs ini.";
    }
  }

  // --- isi pesan; semua yang berasal dari pengunjung lewat kode() atau e()

  private static function tulisIp(array $satu, ?Kunjungan $k): string
  {
    $blokir = $satu['jenis'] === 'blokir';

    return self::baris(
      ($blokir ? '🚫 <b>IP diblokir</b>' : '⚠️ <b>Usulan blokir</b>') . ' · ' . self::situs() . "\n",
      'IP: ' . self::kode($satu['ip']) . self::negara($k?->negara),
      'Alasan: <b>' . self::teks($satu['alasan']) . '</b>',
      $k?->pengguna !== null ? 'Akun: ' . self::kode($k->pengguna) : null,
      $k ? 'Halaman: ' . ($k->asal !== null ? 'form di ' . self::kode($k->asal) : self::kode($k->alamat)) : null,
      $blokir ? "Lama: {$satu['lama']}" : "\n<b>Belum diblokir.</b> Putuskan di dasbor Threatwatch, menu <b>Blokir</b>.",
    );
  }

  /** @return list<string> satu pesan per jenis */
  private static function tulisGabungan(array $tunda, int $sejak): array
  {
    $jam = now()->setTimestamp($sejak)->setTimezone(config('threatwatch.zona_waktu'))->format('H.i T');
    $pesan = [];
    foreach (['blokir' => ['🚫', 'IP lagi diblokir'], 'usulan' => ['⚠️', 'usulan blokir lagi']] as $jenis => [$tanda, $judul]) {
      $isi = array_values(array_filter($tunda, fn ($satu) => $satu['jenis'] === $jenis));
      $lebih = count($isi) - 10;
      $isi && $pesan[] = self::baris(
        "$tanda <b>" . count($isi) . " $judul</b> sejak $jam · " . self::situs() . "\n",
        ...array_map(fn ($satu) => self::kode($satu['ip']) . ' ' . self::teks($satu['alasan']), array_slice($isi, 0, 10)),
        ...($lebih > 0 ? ["dan <b>$lebih lainnya</b>. Lihat dasbor Threatwatch, menu <b>Blokir</b>."] : []),
      );
    }

    return $pesan;
  }

  private static function tulisLogin(Kunjungan $k, string $judul, string $saran): string
  {
    return self::baris(
      "🔑 <b>$judul</b> · " . self::situs() . "\n",
      'Akun: ' . self::kode((string) $k->pengguna),
      'IP: ' . self::kode($k->ip) . self::negara($k->negara),
      'Peramban: ' . self::teks($k->peramban()),
      "\n$saran",
    );
  }

  /** Paket diperbarui dari dasbor. $hasil: baik | kembali (gagal, dikembalikan otomatis) | dikembalikan (atas permintaan). */
  public function pembaruan(string $hasil, array $ubah, ?string $galat, string $oleh): void
  {
    $versi = array_map(fn ($u) => self::kode($u['nama']) . ' ' . self::teks($hasil === 'dikembalikan' ? "$u[ke] → " . ($u['dari'] ?? 'dibuang') : ($u['dari'] ?? 'baru') . " → $u[ke]"), $ubah);
    $isi = implode("\n", array_slice($versi, 0, 10)) . (count($versi) > 10 ? "\ndan <b>" . (count($versi) - 10) . ' lainnya</b>' : '');
    match ($hasil) {
      'baik' => $this->pengaturan('Paket diperbarui', "$isi\n", $oleh),
      'dikembalikan' => $this->pengaturan('Paket dikembalikan ke versi sebelumnya', "$isi\n", $oleh),
      default => $this->pengaturan('Pembaruan paket gagal', self::teks((string) $galat) . "\nSitusnya memakai lagi paket yang lama.\n", $oleh),
    };
  }

  public static function tulisPengaturan(string $judul, string $isi, string $oleh): string
  {
    $oleh = preg_replace('~^(.+) dari (\S+)$~', '<b>$1</b> dari <code>$2</code>', self::teks($oleh), count: $dariIp);

    return self::baris("⚙️ <b>$judul</b> · " . self::situs() . "\n", $isi, 'Oleh: ' . ($dariIp ? $oleh : "<b>$oleh</b>"), "\nBila ini bukan Anda, <b>segera ganti sandi dasbornya</b>.");
  }

  private static function tulisPemeriksaan(array $bahaya, int $berubah, array $paket): string
  {
    $lebih = fn (array $isi, int $maks) => count($isi) > $maks ? ['dan <b>' . (count($isi) - $maks) . ' lainnya</b>'] : [];
    $n = fn (int $angka) => number_format($angka, 0, ',', '.');

    return self::baris(
      ($bahaya ? '🚨 <b>Temuan berbahaya</b>' : '🔎 <b>Temuan pemeriksaan</b>') . ' · ' . self::situs() . "\n",
      ...array_map(fn ($b) => self::kode($b['berkas']) . "\n" . self::teks(PemeriksaBerkas::LABEL[$b['jenis']] ?? $b['jenis']) . "\n", array_slice($bahaya, 0, 5)),
      ...array_map(fn ($teks) => "$teks\n", $lebih($bahaya, 5)),
      ...($berubah ? ['<b>' . $n($berubah) . " berkas kode berubah.</b> Wajar bila Anda baru mengunggah pembaruan; bila tidak, segera periksa.\n"] : []),
      ...($paket ? ['Celah paket tingkat tinggi: ' . implode(', ', array_map(self::kode(...), array_slice($paket, 0, 8))), ...$lebih($paket, 8), ''] : []),
      ...['Rinciannya di dasbor Threatwatch, menu <b>Pemeriksaan</b>.'],
    );
  }

  /** @param iterable<Kunjungan> $teratas */
  private static function tulisRingkasan(CarbonInterface $hari, array $jumlah, int $diblokir, int $usulan, iterable $teratas, int $temuan = 0): string
  {
    $angka = fn (string $nama, int $n) => "$nama: <b>" . number_format($n, 0, ',', '.') . '</b>';
    $ip = [];
    foreach ($teratas as $k) {
      $ip[] = self::kode($k->ip) . self::negara($k->negara) . ', <b>' . number_format((int) $k->n, 0, ',', '.') . ' kali</b>';
    }

    return self::baris(
      '📊 <b>Ringkasan ' . $hari->copy()->locale('id')->translatedFormat('j F Y') . '</b> · ' . self::situs() . "\n",
      $angka('Serangan', (int) ($jumlah['serangan'] ?? 0)),
      $angka('Login gagal', (int) ($jumlah['login_gagal'] ?? 0)),
      $angka('Alamat tidak ditemukan', (int) ($jumlah['tidak_ada'] ?? 0)),
      $angka('IP diblokir otomatis', $diblokir),
      $angka('Usulan menunggu', $usulan),
      $temuan ? $angka('Temuan pemeriksaan', $temuan) : null,
      $ip ? "\n<b>Paling sering menyerang</b>\n" . implode("\n", $ip) : null,
    );
  }

  private static function baris(?string ...$baris): string
  {
    return implode("\n", array_filter($baris, fn ($b) => $b !== null));
  }

  /**
   * Nama situsnya (ditandai bila ini salinan di komputer sendiri), lalu domainnya di baris kedua. Domainnya dari APP_URL,
   * bukan dari permintaan yang sedang berjalan: penyerang bisa mengarang header Host.
   */
  private static function situs(): string
  {
    $host = (string) parse_url((string) config('app.url'), PHP_URL_HOST);
    $domain = Threatwatch::domain();

    return self::teks((string) config('threatwatch.tampilan.nama')) . (AlamatIp::komputerSendiri($host) ? ' (lokal)' : '')
      . ($domain === '' ? '' : "\n🌐 " . self::teks($domain));
  }

  /** "<b>2 hari</b>, sampai 29 Des 14.20 WITA". */
  private static function lama(?CarbonInterface $sampai): string
  {
    if ($sampai === null) {
      return '<b>permanen</b>';
    }
    $lokal = $sampai->copy()->setTimezone(config('threatwatch.zona_waktu'))->locale('id');

    return '<b>' . str_replace(' lagi', '', Tampilan::sisa($sampai)) . '</b>, sampai ' . $lokal->translatedFormat('j M H.i') . $lokal->format(' T');
  }

  /** " 🇸🇬 Singapura", atau kosong bila tidak diketahui. */
  private static function negara(?string $kode): string
  {
    $nama = Tampilan::negara($kode);

    return $nama === null ? '' : ' ' . mb_chr(0x1F1E6 + ord($kode[0]) - 65) . mb_chr(0x1F1E6 + ord($kode[1]) - 65) . " $nama";
  }

  /** Ditulis sebagai kode supaya alamat atau nama kiriman penyerang tidak berubah menjadi tautan yang bisa ditekan. */
  private static function kode(string $teks): string
  {
    return '<code>' . self::teks($teks) . '</code>';
  }

  private static function teks(string $teks): string
  {
    return htmlspecialchars(mb_strimwidth(trim(preg_replace('~\s+~u', ' ', mb_scrub($teks)) ?? ''), 0, 150, '…'), ENT_NOQUOTES | ENT_SUBSTITUTE);
  }
}
