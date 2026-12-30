<?php

namespace Threatwatch;

use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Crypt;
use Throwable;

/** Sambungan ke bot Telegram: menyimpan token (terenkripsi) dan tujuannya, lalu mengirim satu pesan. */
final class Telegram
{
  /** Jenis notifikasi yang bisa dinyalakan satu per satu: kunci => [nama, penjelasan]. */
  public const JENIS = [
    'blokir' => ['IP diblokir otomatis', 'Karena serangan, salah sandi berulang, atau nama terlarang.'],
    'usulan' => ['Usulan blokir baru', 'Di mode Pantau: IP yang menunggu keputusan Anda.'],
    'login' => ['Login mencurigakan', 'Berhasil setelah banyak salah sandi, akun yang sedang ditebak dari banyak IP, atau masuk ke dasbor ini dari IP baru.'],
    'pengaturan' => ['Pengaturan keamanan berubah', 'Mode, sandi, link login, tujuan notifikasi, atau versi paket diganti.'],
    'harian' => ['Ringkasan harian', 'Jumlah kejadian kemarin, dikirim mulai jam 07.00.'],
    'pemeriksaan' => ['Temuan pemeriksaan', 'Webshell, sisipan judi online, kode yang berubah, atau celah paket tingkat tinggi.'],
  ];

  /** Jenis yang sudah ada sebelum pilihan ini ikut disimpan (versi 1.4 ke bawah). */
  private const JENIS_AWAL = ['blokir', 'usulan', 'login', 'pengaturan', 'harian'];

  /** Kejadian rutin: tetap dikirim, tetapi ponselnya tidak berbunyi. */
  public const SENYAP = ['blokir', 'usulan', 'harian'];

  public const POLA_TOKEN = '\d{6,14}:[A-Za-z0-9_\-]{30,60}';

  /** Chat ID, @nama, atau link yang disalin dari Telegram (lihat baca()). Dipakai juga oleh atribut pattern di halamannya. */
  public const POLA_TUJUAN = '-?\d{5,20}|@[A-Za-z][A-Za-z0-9_]{3,31}|(?:https?:\/\/)?t\.me\/(?:c\/\d{5,20}|[A-Za-z][A-Za-z0-9_]{3,31})(?:\/\d{1,12}){0,2}\/?(?:\?\S*)?';

  private Factory $http;

  /**
   * Token bot menjadi bagian dari alamat API-nya. Karena itu Factory-nya milik sendiri, bukan Http:: milik aplikasi:
   * pencatat permintaan keluar (Telescope, Pulse, dan sejenisnya) tidak ikut menyimpan token itu.
   */
  public function __construct(private Pengaturan $aturan, ?Factory $http = null)
  {
    $this->http = $http ?? new Factory;
  }

  /**
   * Isian tujuan menjadi Chat ID dan nomor topiknya. Link topik (t.me/c/123/15) menunjuk topik yang sudah ada. Pada link
   * pesan di dalam topik (t.me/c/123/15/99) hanya grupnya yang dipakai: topik itu bisa jadi milik situs lain.
   *
   * @return array{tujuan: string, topik: ?int}
   */
  public static function baca(string $isian): array
  {
    if (! preg_match('~t\.me/(?:c/(\d+)|(\w+))((?:/\d+)*)~', $isian, $m)) {
      return ['tujuan' => trim($isian), 'topik' => null];
    }
    $nomor = array_values(array_filter(explode('/', $m[3])));

    return ['tujuan' => $m[1] !== '' ? "-100$m[1]" : "@$m[2]", 'topik' => count($nomor) === 1 && $nomor[0] > 1 ? (int) $nomor[0] : null]; // 1 = General
  }

  /** @return array{token: string, tujuan: string, topik: ?int, jenis: list<string>} */
  public function atur(): array
  {
    $a = array_merge(['token' => '', 'tujuan' => '', 'topik' => null, 'jenis' => array_keys(self::JENIS)], (array) $this->aturan->ambil('telegram'));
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

  /** @param array{token: string, tujuan: string, topik: ?int, jenis: list<string>}|null $a null = putuskan */
  public function simpan(?array $a): void
  {
    $this->aturan->simpan(['telegram' => $a === null ? [] : ['token' => Crypt::encryptString($a['token']), 'dikenal' => array_keys(self::JENIS)] + $a]);
  }

  /**
   * Bila tujuannya grup bertopik, situs ini mendapat topiknya sendiri, supaya notifikasi beberapa situs tidak bercampur.
   * Channel, grup biasa, dan chat pribadi tidak punya topik.
   *
   * @return string|null penjelasan bila topiknya belum bisa dibuat; pesannya tetap masuk ke General
   */
  public function siapkanTopik(): ?string
  {
    $a = $this->atur();
    $grup = $this->panggil('getChat', ['chat_id' => $a['tujuan']], $a);
    if ($grup?->json('ok') !== true) {
      return null; // sebabnya dijelaskan kirim()
    }
    if ($grup->json('result.is_forum') !== true) {
      $a['topik'] === null || $this->simpan(['topik' => null] + $a); // nomor di linknya ternyata nomor pesan

      return null;
    }

    return $a['topik'] === null ? $this->buatTopik($a) : null;
  }

  private function buatTopik(array $a): ?string
  {
    $nama = Threatwatch::domain() ?: (string) config('threatwatch.tampilan.nama');
    $jawab = $this->panggil('createForumTopic', ['chat_id' => $a['tujuan'], 'name' => mb_substr($nama, 0, 128)], $a);
    if ($topik = (int) $jawab?->json('result.message_thread_id')) {
      $this->simpan(['topik' => $topik] + $a);

      return null;
    }

    return 'Topik untuk situs ini belum bisa dibuat. ' . ($jawab === null || $jawab->status() === 429 || $jawab->serverError()
      ? 'Tekan Kirim pesan uji beberapa menit lagi.'
      : 'Jadikan bot admin grup dengan izin Kelola topik, lalu tekan Kirim pesan uji.');
  }

  /** Satu permintaan ke Bot API. null bila tidak tersambung: pesan galatnya memuat token, jadi tidak diteruskan ke mana pun. */
  private function panggil(string $metode, array $isi, array $a): ?Response
  {
    try {
      return $this->http->connectTimeout(3)->timeout(6)->acceptJson()->asJson()
        ->post(rtrim((string) config('threatwatch.telegram_api'), '/') . "/bot{$a['token']}/$metode", $isi);
    } catch (Throwable) {
      return null;
    }
  }

  /**
   * @param  array{token: string, tujuan: string, topik: ?int}|null  $lewat  selain yang tersimpan, mis. tujuan lama yang baru saja diganti
   * @param  bool  $senyap  tanpa bunyi di ponsel
   * @return array{galat: ?string, ulang: bool, nama: ?string} galat null = terkirim; ulang = gangguan sementara
   */
  public function kirim(string $teks, ?array $lewat = null, bool $senyap = false): array
  {
    $a = $lewat ?? $this->atur();
    $jawab = $this->panggil('sendMessage', [
      'chat_id' => $a['tujuan'],
      'text' => $teks,
      'parse_mode' => 'HTML',
      'link_preview_options' => ['is_disabled' => true],
    ] + ($a['topik'] === null ? [] : ['message_thread_id' => $a['topik']]) + ($senyap ? ['disable_notification' => true] : []), $a);
    if ($jawab === null) {
      return ['galat' => 'Server ini tidak bisa menghubungi Telegram. Coba lagi nanti, atau tanyakan ke pengelola hosting apakah api.telegram.org ditutup.', 'ulang' => true, 'nama' => null];
    }

    if ($jawab->json('ok') === true) {
      $chat = (array) $jawab->json('result.chat');

      return ['galat' => null, 'ulang' => false, 'nama' => ($chat['title'] ?? $chat['first_name'] ?? $chat['username'] ?? $a['tujuan']) . ($a['topik'] === null ? '' : ', di topik situs ini')];
    }

    // Grup biasa yang berubah menjadi supergrup, mis. karena topiknya dinyalakan, mendapat Chat ID baru.
    if ($lewat === null && $pindah = $jawab->json('parameters.migrate_to_chat_id')) {
      $this->simpan(['tujuan' => (string) $pindah] + $a);
      $this->siapkanTopik();

      return $this->kirim($teks, $this->atur(), $senyap);
    }

    // Topiknya sudah dihapus: dibuatkan lagi. Bila tidak bisa, pesannya masuk ke General daripada hilang.
    if ($a['topik'] !== null && preg_match('~thread not found|topic_deleted|topic_id_invalid~i', (string) $jawab->json('description'))) {
      $a['topik'] = null;
      if ($lewat === null) {
        $this->simpan($a);
        $this->buatTopik($a);
        $a = $this->atur();
      }

      return $this->kirim($teks, $a, $senyap);
    }

    return ['galat' => self::jelaskan($jawab->status(), (string) $jawab->json('description')), 'ulang' => $jawab->status() === 429 || $jawab->serverError(), 'nama' => null];
  }

  private static function jelaskan(int $status, string $asli): string
  {
    $ada = fn (string $pola) => preg_match("~$pola~i", $asli) === 1;

    return match (true) {
      in_array($status, [401, 404], true) => 'Token botnya salah atau sudah diganti. Salin lagi dari @BotFather.',
      $ada('chat not found') => 'Tujuannya tidak ditemukan. Tambahkan dulu botnya ke grup atau channel itu. Chat ID-nya diawali -100.',
      $ada("can't initiate|blocked by the user") => 'Bot belum boleh mengirim ke chat itu. Buka chat botnya di Telegram, tekan Mulai, lalu coba lagi.',
      $ada('administrator rights|not enough rights|no rights|write_forbidden') => 'Bot belum boleh mengirim pesan di sana. Jadikan admin dengan izin memposting pesan.',
      $ada('topic_closed') => 'Topik situs ini ditutup di Telegram. Buka lagi topiknya, atau jadikan bot admin dengan izin Kelola topik.',
      $ada('not a member|kicked') => 'Bot belum menjadi anggota channel atau grup itu. Tambahkan sebagai admin.',
      $status === 429 => 'Telegram meminta menunggu sebentar. Coba lagi beberapa menit lagi.',
      $status >= 500 => 'Telegram sedang bermasalah. Coba lagi beberapa menit lagi.',
      default => 'Telegram menolak pesannya: ' . ($asli !== '' ? mb_strimwidth($asli, 0, 160, '…') : "status $status"),
    };
  }
}
