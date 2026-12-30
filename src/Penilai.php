<?php

namespace Threatwatch;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;

/**
 * Memutuskan apakah pengirim sebuah permintaan sudah pantas diblokir. Login gagal, dan serangan di mode lindungi, dinilai
 * sebelum jawabannya dikirim, jadi yang diblokir langsung melihat halaman penolakan; sisanya dinilai sesudahnya, supaya
 * pengunjung tidak menunggu.
 */
final class Penilai
{
  /** Catatan yang dibaca paling banyak sekian kali batasnya; sebanyak itu pasti sudah cukup untuk memutuskan. */
  private const BACA = 10;

  /**
   * Hukuman bertingkat, dalam detik: blokir kedua, lalu ketiga dan seterusnya. Yang pertama diatur di Pengaturan (LAMA). Tidak
   * ada yang permanen, karena IP bisa berpindah ke orang lain; itu keputusan admin.
   */
  private const TANGGA = [
    'serangan' => [7 * 86400, 30 * 86400], 'link' => [7 * 86400, 30 * 86400], 'luar' => [7 * 86400, 30 * 86400], 'login' => [6 * 3600, 86400],
  ];

  private const LAMA = ['serangan' => 'lama_blokir', 'link' => 'lama_blokir_link', 'luar' => 'lama_blokir_luar', 'login' => 'lama_blokir_login'];

  /** Sekian hari tanpa blokir berikutnya mengembalikan hitungannya ke awal. */
  private const LUPA = ['serangan' => 90, 'link' => 90, 'luar' => 90, 'login' => 7];

  /** Berkas yang dimuat sendiri oleh halaman; satu galeri yang gambarnya hilang bisa meminta puluhan sekaligus. */
  public const PELENGKAP = '~\.(jpe?g|png|gif|webp|avif|svg|ico|bmp|css|m?js|map|woff2?|ttf|otf|eot|mp[34]|webm|ogg)$~i';

  private const GAMBAR = '~\.(jpe?g|png|gif|webp|avif|svg|ico|bmp|mp[34]|webm|ogg)$~i';

  public function __construct(
    private Pengaturan $aturan,
    private DaftarBlokir $daftar,
    private BotResmi $bot,
  ) {}

  public function nilai(Request $request, Catatan $catatan, bool $sudahLogin): void
  {
    match ($catatan->jenis) {
      'serangan' => $this->serangan($request, $catatan),
      'tidak_ada' => $sudahLogin ? null : $this->tidakAda($request, $catatan),
      default => null,
    };
  }

  /**
   * Login yang baru saja gagal dan belum dicatat. Berlaku di kedua mode: yang dihitung kejadian pasti, bukan dugaan pola.
   *
   * @return bool IP-nya sekarang diblokir
   */
  public function loginGagal(Catatan $c): bool
  {
    if ($hukum = $this->sejakPertama($c)) {
      return $this->hukum($c, ...$hukum);
    }

    $batas = (int) $this->aturan->ambil('gagal_login');
    $kali = $this->terakhir($c, 'login_gagal')->count() + 1;

    return $batas > 0 && $kali >= $batas && $this->hukum($c, 'login', "Salah sandi $kali kali dalam 1 jam");
  }

  /**
   * Login yang ditolak PenjagaAkun sebelum sandinya diperiksa. Tidak ikut dihitung sebagai salah sandi, tetapi yang memang
   * diblokir sejak kejadian pertama tetap diblokir.
   *
   * @return bool IP-nya sekarang diblokir
   */
  public function loginDitahan(Catatan $c): bool
  {
    $hukum = $this->sejakPertama($c);

    return $hukum !== null && $this->hukum($c, ...$hukum);
  }

  /** @return array{string, string}|null golongan dan alasannya, bila satu kali gagal login sudah cukup untuk memblokir */
  private function sejakPertama(Catatan $c): ?array
  {
    $nama = mb_strtolower(trim($c->namaDepan ?? (string) $c->pengguna));
    $terlarang = ! $c->akunAda && $this->terlarang($nama) ? "Coba login nama terlarang: $nama" : null;

    return match (true) {
      $this->asing($c) && ! $this->pernahLogin($c) => ['luar', $terlarang ?? 'Gagal login dari luar negeri'],
      $terlarang !== null => ['login', $terlarang],
      default => null,
    };
  }

  public function terlarang(string $nama): bool
  {
    $baku = fn ($n) => mb_strtolower(trim((string) $n));

    return $baku($nama) !== '' && in_array($baku($nama), array_map($baku, (array) $this->aturan->ambil('nama_terlarang')), true);
  }

  private function serangan(Request $request, Catatan $c): void
  {
    [$langsung, $alasan] = match (true) {
      (bool) $c->temuan?->langsung => ['link', $c->aturan],
      self::dimuatHalaman($request) => [null, null],
      $this->asing($c) => ['luar', $c->aturan],
      $this->bergiliran($request, $c) => ['serangan', "$c->aturan, bergiliran dari banyak IP"],
      default => [null, null],
    };
    if ($langsung && ! $this->pernahLogin($c)) {
      $this->putuskan($request, $c, (string) $alasan, $langsung);

      return;
    }

    $batas = (int) $this->aturan->ambil('serangan');
    if ($batas > 0 && $this->jumlahSerangan($c, $batas) >= $batas) {
      $this->putuskan($request, $c, (string) $c->aturan);
    }
  }

  /** Dari luar negeri menurut Pengaturan. Yang negaranya tidak diketahui dinilai dengan batas biasa. */
  private function asing(Catatan $c): bool
  {
    return $c->negara !== null && $this->aturan->ambil('luar_negeri') && ! in_array($c->negara, (array) $this->aturan->ambil('negara_kecuali'), true);
  }

  /**
   * Jaringan yang pernah berhasil login, selama catatannya masih ada, tidak diblokir sejak kejadian pertama: satu IP bisa
   * dipakai banyak orang, dan satu bookmark lama tidak boleh menutup akses semuanya. Batas biasa tetap berlaku.
   */
  public function pernahLogin(Catatan $c): bool
  {
    return Kunjungan::where('jaring', $c->jaring)->where('jenis', 'login_berhasil')->exists();
  }

  /**
   * Penyerang yang bergiliran memakai banyak IP, masing-masing hanya satu atau dua permintaan, tidak pernah sampai ke batas per
   * IP. Isi kiriman tidak ikut: yang salah terbaca di halaman asli bisa datang dari banyak pengunjung biasa. Begitu juga 404
   * biasa, jadi link rusak yang ramai dibuka tidak pernah dinilai di sini.
   */
  private function bergiliran(Request $request, Catatan $c): bool
  {
    $batas = (int) config('threatwatch.serangan_bergiliran', 5);
    if ($batas < 1 || ! $c->temuan || $c->temuan->dariIsi()) {
      return false;
    }

    $jalur = mb_scrub(Str::before($request->getRequestUri(), '?')); // seperti yang disimpan; MySQL menolak byte yang rusak

    return Kunjungan::where('jenis', 'serangan')->where('waktu', '>=', now()->subHour())
      ->where(fn (Builder $q) => $q->where('alamat', $jalur)->orWhereRaw('substr(alamat, 1, ' . (mb_strlen($jalur) + 1) . ') = ?', ["$jalur?"]))
      ->distinct()->count('jaring') >= $batas;
  }

  /**
   * Dimuat oleh sebuah halaman, bukan diminta langsung. Gambar selalu dianggap begitu, karena pembuat pratinjau link dan pencarian
   * gambar memintanya tanpa tanda apa pun. CSS, skrip, dan config.json hanya bila perambannya menyebut halaman yang memuatnya;
   * pemindai memintanya langsung.
   */
  private static function dimuatHalaman(Request $request): bool
  {
    $jalur = $request->getPathInfo();
    if (! self::pelengkap($jalur)) {
      return false;
    }

    $induk = fn (?string $host) => preg_replace('/^www\./', '', strtolower((string) $host));
    [$situs, $asal] = [$induk($request->getHost()), $induk(parse_url((string) $request->headers->get('Referer'), PHP_URL_HOST) ?: null)];

    return preg_match(self::GAMBAR, $jalur)
      || in_array($request->headers->get('Sec-Fetch-Site'), ['same-origin', 'same-site', 'cross-site'], true)
      || ($asal !== '' && ($asal === $situs || str_ends_with($asal, ".$situs") || str_ends_with($situs, ".$asal")));
  }

  private static function pelengkap(string $jalur): bool
  {
    return preg_match(self::PELENGKAP, $jalur) || strtolower($jalur) === '/config.json';
  }

  /** Setiap serangan dihitung, juga yang sama persis. Kecuali yang biasa dimuat oleh sebuah halaman: alamat yang sama cukup dihitung sekali. */
  private function jumlahSerangan(Catatan $c, int $batas): int
  {
    return $this->terakhir($c, 'serangan')->latest('waktu')->latest('id')->limit($batas * self::BACA)->pluck('alamat')
      ->map(fn (string $alamat) => Str::before($alamat, '?'))
      ->unique(fn (string $jalur, int $ke) => self::pelengkap($jalur) ? $jalur : $ke)->count();
  }

  /**
   * Yang dihitung alamat yang berbeda. Pemindai menebak banyak alamat, sedangkan halaman yang rusak meminta alamat yang sama
   * berulang kali, atau gambar yang hilang; pembacanya tidak boleh ikut diblokir.
   */
  private function tidakAda(Request $request, Catatan $c): void
  {
    $batas = (int) $this->aturan->ambil('banyak_404');
    if ($batas < 1 || preg_match(self::PELENGKAP, $request->getPathInfo())) {
      return;
    }

    $berbeda = $this->terakhir($c, 'tidak_ada', menit: 1)->latest('waktu')->latest('id')->limit($batas * self::BACA)->pluck('alamat')
      ->map(fn (string $alamat) => Str::before($alamat, '?'))->reject(fn (string $jalur) => preg_match(self::PELENGKAP, $jalur))
      ->unique()->count();
    if ($berbeda >= $batas) {
      $this->putuskan($request, $c, 'Banyak 404, pemindai otomatis');
    }
  }

  private function putuskan(Request $request, Catatan $c, string $alasan, string $golongan = 'serangan'): void
  {
    // Pemeriksaan DNS bisa makan waktu, jadi baru dilakukan di sini, saat memang akan memblokir.
    if ($this->bot->asli($c->ip, (string) $request->userAgent())) {
      return;
    }

    if (! $this->aturan->melindungi()) {
      $this->daftar->usulkan($c->ip, $alasan);

      return;
    }

    $this->hukum($c, $golongan, $alasan);
  }

  /** @return bool IP-nya sekarang diblokir */
  private function hukum(Catatan $c, string $golongan, string $alasan): bool
  {
    [$lama, $ke] = $this->hukuman($c, $golongan);

    $berhasil = $this->daftar->blokir($c->ip, $lama, $ke > 1 ? "Blokir ke-$ke: $alasan" : $alasan, $golongan === 'login' ? 'login' : 'otomatis') === null;
    $c->memblokir = $this->daftar->baru;

    return $berhasil;
  }

  /**
   * IP yang kembali setelah blokirnya habis dihukum lebih lama. Yang dihitung hanya blokir yang benar-benar dijalani sampai
   * habis, setelah terakhir kali IP ini dilepas atau usulannya diabaikan. Login punya tangga dan hitungan sendiri yang lebih
   * ringan: satu IP bisa dipakai banyak orang, dan satu orang yang lupa sandi tidak boleh menutup akses semuanya berhari-hari.
   *
   * @return array{int, int} lamanya dalam detik, dan ini blokir yang ke berapa
   */
  private function hukuman(Catatan $c, string $golongan): array
  {
    $lama = (int) $this->aturan->ambil(self::LAMA[$golongan]);
    if (! $this->aturan->ambil('bertingkat')) {
      return [$lama, 1];
    }

    $riwayat = fn () => Blokir::where('jaring', $c->jaring);
    $dilepas = (int) $riwayat()->whereNotNull('dilepas_pada')
      ->where(fn ($q) => $q->whereNull('dilepas_oleh')->orWhere('dilepas_oleh', '!=', DaftarBlokir::DIGANTI))->max('id');
    $dijalani = $riwayat()->where('id', '>', $dilepas)->where('usulan', false)->where('sumber', $golongan === 'login' ? '=' : '!=', 'login')
      ->where('sampai', '<=', now())->where(fn ($q) => $q->whereNull('dilepas_pada')->orWhereColumn('dilepas_pada', '>=', 'sampai'))
      ->orderByDesc('id')->get();

    [$kali, $berikutnya] = [0, now()];
    foreach ($dijalani as $b) {
      if ($b->sampai->lt($berikutnya->copy()->subDays(self::LUPA[$golongan]))) {
        break;
      }
      [$kali, $berikutnya] = [$kali + 1, $b->dibuat_pada];
    }

    // Lama yang diatur di Pengaturan adalah batas bawahnya: tangga ini hanya bisa memperpanjang.
    return [$kali === 0 ? $lama : max($lama, self::TANGGA[$golongan][min($kali, 2) - 1]), $kali + 1];
  }

  /** Kejadian dalam sekian menit terakhir; yang terjadi sebelum blokirnya dilepas (atau usulannya diabaikan) tidak dihitung lagi. */
  private function terakhir(Catatan $c, string $jenis, int $menit = 60): Builder
  {
    $dilepas = Blokir::where('jaring', $c->jaring)->max('dilepas_pada');

    return Kunjungan::where('jaring', $c->jaring)->where('jenis', $jenis)->where('waktu', '>=', now()->subMinutes($menit))
      ->when($dilepas, fn ($q) => $q->where('waktu', '>', $dilepas));
  }
}
