<?php

namespace Threatwatch;

use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Crypt;
use Throwable;

/** Sambungan ke bot Telegram: menyimpan token (terenkripsi) dan tujuannya, lalu mengirim satu pesan. */
final class Telegram
{
  /** Jenis notifikasi yang bisa dinyalakan satu per satu: kunci => [nama, penjelasan]. */
  public const JENIS = [
    'blokir' => ['IP diblokir otomatis', 'Karena serangan, salah sandi berulang, atau nama terlarang.'],
    'usulan' => ['Usulan blokir baru', 'Di mode Pantau: IP yang menunggu keputusan Anda.'],
    'login' => ['Login mencurigakan', 'Berhasil setelah banyak salah sandi, atau masuk ke dasbor ini dari IP baru.'],
    'pengaturan' => ['Pengaturan keamanan berubah', 'Mode, sandi, link login, tujuan notifikasi, atau versi paket diganti.'],
    'harian' => ['Ringkasan harian', 'Jumlah kejadian kemarin, dikirim mulai jam 07.00.'],
    'pemeriksaan' => ['Temuan pemeriksaan', 'Webshell, sisipan judi online, kode yang berubah, atau celah paket tingkat tinggi.'],
  ];

  /** Jenis yang sudah ada sebelum pilihan ini ikut disimpan (versi 1.4 ke bawah). */
  private const JENIS_AWAL = ['blokir', 'usulan', 'login', 'pengaturan', 'harian'];

  public const POLA_TOKEN = '\d{6,14}:[A-Za-z0-9_\-]{30,60}';

  public const POLA_TUJUAN = '-?\d{5,20}|@[A-Za-z][A-Za-z0-9_]{3,31}';

  private Factory $http;

  /**
   * Token bot menjadi bagian dari alamat API-nya. Karena itu Factory-nya milik sendiri, bukan Http:: milik aplikasi:
   * pencatat permintaan keluar (Telescope, Pulse, dan sejenisnya) tidak ikut menyimpan token itu.
   */
  public function __construct(private Pengaturan $aturan, ?Factory $http = null)
  {
    $this->http = $http ?? new Factory;
  }

  /** @return array{token: string, tujuan: string, jenis: list<string>} */
  public function atur(): array
  {
    $a = array_merge(['token' => '', 'tujuan' => '', 'jenis' => array_keys(self::JENIS)], (array) $this->aturan->ambil('telegram'));
    try {
      $a['token'] = $a['token'] === '' ? '' : Crypt::decryptString($a['token']);
    } catch (DecryptException) {
      $a['token'] = ''; // APP_KEY aplikasinya diganti
    }
    // Jenis yang baru ada setelah pilihannya disimpan dianggap menyala, supaya pembaruan tidak diam-diam tidak mengabarkan.
    $a['jenis'] = array_values(array_unique([...$a['jenis'], ...array_diff(array_keys(self::JENIS), $a['dikenal'] ?? self::JENIS_AWAL)]));
    unset($a['dikenal']);

    return $a;
  }

  /** Token dan tujuannya sudah diisi. Diperiksa di setiap permintaan, jadi tokennya tidak dibuka dulu. */
  public function siap(): bool
  {
    $a = (array) $this->aturan->ambil('telegram');

    return ($a['token'] ?? '') !== '' && ($a['tujuan'] ?? '') !== '';
  }

  public function mau(string $jenis): bool
  {
    return $this->siap() && in_array($jenis, $this->atur()['jenis'], true);
  }

  /** @param array{token: string, tujuan: string, jenis: list<string>}|null $a null = putuskan */
  public function simpan(?array $a): void
  {
    $this->aturan->simpan(['telegram' => $a === null ? [] : ['token' => Crypt::encryptString($a['token']), 'dikenal' => array_keys(self::JENIS)] + $a]);
  }

  /**
   * @param  array{token: string, tujuan: string}|null  $lewat  selain yang tersimpan, mis. tujuan lama yang baru saja diganti
   * @return array{galat: ?string, ulang: bool, nama: ?string} galat null = terkirim; ulang = gangguan sementara
   */
  public function kirim(string $teks, ?array $lewat = null): array
  {
    $a = $lewat ?? $this->atur();
    try {
      $jawab = $this->http->connectTimeout(3)->timeout(6)->acceptJson()->asJson()
        ->post(rtrim((string) config('threatwatch.telegram_api'), '/') . "/bot{$a['token']}/sendMessage", [
          'chat_id' => $a['tujuan'],
          'text' => $teks,
          'parse_mode' => 'HTML',
          'link_preview_options' => ['is_disabled' => true],
        ]);
    } catch (Throwable) { // pesan galatnya memuat token, jadi tidak diteruskan ke mana pun
      return ['galat' => 'Server ini tidak bisa menghubungi Telegram. Coba lagi nanti, atau tanyakan ke pengelola hosting apakah api.telegram.org ditutup.', 'ulang' => true, 'nama' => null];
    }

    if ($jawab->json('ok') === true) {
      $chat = (array) $jawab->json('result.chat');

      return ['galat' => null, 'ulang' => false, 'nama' => $chat['title'] ?? $chat['first_name'] ?? $chat['username'] ?? $a['tujuan']];
    }

    // Grup biasa yang berubah menjadi supergrup mendapat Chat ID baru.
    if ($lewat === null && $pindah = $jawab->json('parameters.migrate_to_chat_id')) {
      $this->simpan(['tujuan' => (string) $pindah] + $a);

      return $this->kirim($teks, ['tujuan' => (string) $pindah] + $a);
    }

    return ['galat' => self::jelaskan($jawab->status(), (string) $jawab->json('description')), 'ulang' => $jawab->status() === 429 || $jawab->serverError(), 'nama' => null];
  }

  private static function jelaskan(int $status, string $asli): string
  {
    $ada = fn (string $pola) => preg_match("~$pola~i", $asli) === 1;

    return match (true) {
      in_array($status, [401, 404], true) => 'Token botnya salah atau sudah diganti. Salin lagi dari @BotFather.',
      $ada('chat not found') => 'Chat ID tidak ditemukan. Chat ID channel diawali -100, dan botnya harus sudah ditambahkan ke sana.',
      $ada("can't initiate|blocked by the user") => 'Bot belum boleh mengirim ke chat itu. Buka chat botnya di Telegram, tekan Mulai, lalu coba lagi.',
      $ada('administrator rights|not enough rights|no rights|write_forbidden') => 'Bot belum boleh mengirim pesan di sana. Jadikan admin dengan izin memposting pesan.',
      $ada('not a member|kicked') => 'Bot belum menjadi anggota channel atau grup itu. Tambahkan sebagai admin.',
      $status === 429 => 'Telegram meminta menunggu sebentar. Coba lagi beberapa menit lagi.',
      $status >= 500 => 'Telegram sedang bermasalah. Coba lagi beberapa menit lagi.',
      default => 'Telegram menolak pesannya: ' . ($asli !== '' ? mb_strimwidth($asli, 0, 160, '…') : "status $status"),
    };
  }
}
