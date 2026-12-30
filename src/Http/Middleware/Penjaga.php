<?php

namespace Threatwatch\Http\Middleware;

use Closure;
use Illuminate\Auth\SessionGuard;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpFoundation\Response;
use Threatwatch\Akun;
use Threatwatch\AlamatIp;
use Threatwatch\Catatan;
use Threatwatch\DaftarBlokir;
use Threatwatch\Detektor;
use Threatwatch\Htaccess;
use Threatwatch\Models\Kunjungan;
use Threatwatch\Notifikasi;
use Threatwatch\Pemeriksa;
use Threatwatch\Pencatat;
use Threatwatch\Pengaturan;
use Threatwatch\PenjagaAkun;
use Threatwatch\Penghitung;
use Threatwatch\Penilai;
use Threatwatch\Threatwatch;
use Throwable;

/**
 * Middleware global paling depan (dipasang ThreatwatchServiceProvider): menolak IP yang diblokir, membatasi permintaan
 * beruntun, dan memeriksa alamatnya. Pencatatan dan keputusan memblokir dilakukan di terminate(), setelah halaman
 * terkirim, kecuali untuk login gagal dan serangan. Gangguan di sini (database mati, disk penuh) tidak boleh membuat
 * situsnya ikut mati.
 */
final class Penjaga
{
  /** Dicari sendiri oleh peramban, ponsel, aplikasi email, dan mesin pencari di setiap situs; tidak adanya bukan kejadian. */
  private const DICARI_SENDIRI = '~^/(\.well-known/|((app-)?ads|llms(-full)?|robots|humans|security)\.txt$|favicon\.ico$|apple-touch-icon[\w-]*\.png$|browserconfig\.xml$|autodiscover/autodiscover\.xml$)~i';

  public function handle(Request $request, Closure $next): Response
  {
    $respons = $this->jawab($request, $next);
    if (Threatwatch::dasbor($request)) {
      $respons->headers->set('X-Robots-Tag', 'noindex, nofollow'); // juga untuk yang bukan HTML, dan untuk 404-nya
    }

    return $respons;
  }

  private function jawab(Request $request, Closure $next): Response
  {
    // Di sini, bukan di rute: cache rute lama di server belum mengenal rute baru.
    if ($jawaban = Htaccess::jawab($request)) {
      return $jawaban;
    }

    if (! Threatwatch::aktif()) {
      return $next($request);
    }

    $respons = $this->periksa($request) ?? $next($request);

    return $this->loginGagal($request) ?? $this->serangan($request, $respons) ?? $respons;
  }

  public function terminate(Request $request, Response $respons): void
  {
    if (! $catatan = Catatan::milik($request)) {
      return;
    }

    $kunjungan = $catatan->kunjungan;
    try {
      if ($this->menyerang($catatan, $respons)) {
        $catatan->tandai('serangan', $catatan->temuan->label, $catatan->temuan->cuplikan);
      } elseif ($respons->getStatusCode() === 404 && ! $request->is(...(array) config('threatwatch.kecualikan')) && ! preg_match(self::DICARI_SENDIRI, $request->getPathInfo())) {
        $catatan->jenis ??= 'tidak_ada';
      }

      if (! $kunjungan) {
        $kunjungan = app(Pencatat::class)->catat($request, $respons, $catatan);
        app(Penilai::class)->nilai($request, $catatan, self::sudahLogin(pulihkan: false));
        $this->tandaiPemicu($catatan, $kunjungan);
      }
      $kunjungan?->jenis === 'login_berhasil' && app(Notifikasi::class)->login($kunjungan);
      app(DaftarBlokir::class)->rapikan();
    } catch (Throwable) {
      // Tabel belum ada atau database mati: kunjungan ini tidak tercatat.
    }

    try {
      Pemeriksa::menumpang($request);
    } catch (Throwable) {
      // Foldernya tidak bisa ditulis: Beranda sudah memperingatkannya.
    }

    try {
      app(Notifikasi::class)->kirim($kunjungan);
    } catch (Throwable) {
      // Notifikasi yang gagal tidak boleh mengganggu situsnya.
    }
  }

  public static function tolak(Request $request, int $status, string $judul, string $pesan, array $kepala = [], string $font = 'tolak'): Response
  {
    $kepala += ['Cache-Control' => 'no-store, private'];

    return $request->expectsJson()
      ? response()->json(['message' => $pesan], $status, $kepala)
      : response()->view('threatwatch::ditolak', compact('status', 'judul', 'pesan', 'font'), $status, $kepala);
  }

  private static function tolakBlokir(Request $request): Response
  {
    return self::tolak($request, 403, 'Akses dibatasi', 'Akses ke situs ini dari jaringan Anda sedang dibatasi oleh pengelola situs. Silakan coba lagi nanti.', font: 'blokir');
  }

  public static function tolakSerangan(Request $request): Response
  {
    return self::tolak($request, 403, 'Permintaan ditolak', 'Isi permintaan ini menyerupai serangan, jadi tidak diproses. Bila menurut Anda ini keliru, hubungi pengelola situs.');
  }

  /**
   * @param  bool  $pulihkan  false = session-nya sudah disimpan. Login "Ingat saya" tidak boleh dipulihkan lagi: Laravel akan
   *   menghapus session yang lama, dan penggantinya tidak pernah sampai ke pengunjungnya.
   */
  public static function sudahLogin(bool $pulihkan = true): bool
  {
    try {
      if (Akun::aktif()) {
        return true;
      }
      foreach ((array) config('threatwatch.guard') as $nama) {
        $guard = Auth::guard($nama);
        if ($pulihkan || ! $guard instanceof SessionGuard ? $guard->check() : $guard->hasUser() || $guard->getSession()->has($guard->getName())) {
          return true;
        }
      }
    } catch (Throwable) {
    }

    return false;
  }

  /** Halaman penolakan bila login yang baru saja gagal atau ditahan ini membuat IP-nya diblokir. */
  private function loginGagal(Request $request): ?Response
  {
    $catatan = Catatan::milik($request);
    try {
      $diblokir = match (true) {
        $catatan?->jenis === 'login_gagal' => app(Penilai::class)->loginGagal($catatan),
        $catatan?->jenis === 'dibatasi' && $catatan->aturan === PenjagaAkun::ATURAN => app(Penilai::class)->loginDitahan($catatan),
        default => false,
      };

      return $diblokir ? self::tolakBlokir($request) : null;
    } catch (Throwable) {
      return null; // Tabel belum ada atau database mati.
    }
  }

  /** Temuan pada alamat yang memang dilayani aplikasinya bukan serangan. */
  private function menyerang(Catatan $catatan, Response $respons): bool
  {
    return $catatan->temuan && $catatan->jenis !== 'diblokir'
      && (! $catatan->temuan->bilaTidakAda || in_array($respons->getStatusCode(), [400, 403, 404, 405, 410], true));
  }

  /**
   * Mode lindungi: serangan dicatat dan dinilai sebelum dijawab, karena pemindai mengirim permintaan berikutnya begitu
   * jawabannya tiba. Halaman penolakan bila IP-nya sekarang diblokir, juga oleh permintaan lain yang datang bersamaan.
   */
  private function serangan(Request $request, Response $respons): ?Response
  {
    $catatan = Catatan::milik($request);
    try {
      if (! $catatan || ! $this->menyerang($catatan, $respons) || ! app(Pengaturan::class)->melindungi()) {
        return null;
      }

      $daftar = app(DaftarBlokir::class);
      if ($blokir = $daftar->periksa($catatan->ip)) {
        $catatan->tandai('diblokir', $blokir['alasan']);

        return self::tolakBlokir($request);
      }

      $catatan->tandai('serangan', $catatan->temuan->label, $catatan->temuan->cuplikan);
      $catatan->kunjungan = app(Pencatat::class)->catat($request, $respons, $catatan);
      app(Penilai::class)->nilai($request, $catatan, false);

      if (! $daftar->periksa($catatan->ip)) {
        return null;
      }

      $tolak = self::tolakBlokir($request);
      $catatan->kunjungan?->update(['status' => $tolak->getStatusCode()]); // barisnya ditulis sebelum jawabannya diganti
      $this->tandaiPemicu($catatan, $catatan->kunjungan);

      return $tolak;
    } catch (Throwable) {
      return null; // Tabel belum ada atau database mati.
    }
  }

  /** Terpisah dari penulisan barisnya: kolomnya baru ada setelah threatwatch:install, dan pencatatan tidak boleh ikut gagal. */
  private function tandaiPemicu(Catatan $catatan, ?Kunjungan $kunjungan): void
  {
    try {
      $catatan->memblokir && $kunjungan?->update(['memblokir' => true]);
    } catch (Throwable) {
    }
  }

  /** Respons penolakan, atau null bila boleh lanjut. */
  private function periksa(Request $request): ?Response
  {
    try {
      $ip = AlamatIp::dari($request);
      $request->attributes->set(Catatan::class, $catatan = new Catatan($ip, AlamatIp::jaring($ip), AlamatIp::negara($request)));
      $daftar = app(DaftarBlokir::class);

      if ($daftar->putih($ip)) {
        return null;
      }

      if ($blokir = $daftar->periksa($ip)) {
        $catatan->tandai('diblokir', $blokir['alasan']);

        return self::tolakBlokir($request);
      }

      $aturan = app(Pengaturan::class);
      $batas = (int) $aturan->ambil('permintaan_per_menit');
      if ($batas > 0 && ($kali = app(Penghitung::class)->tambah('permintaan', $catatan->jaring)) > $batas) {
        $catatan->tandai('dibatasi', "Lebih dari $batas permintaan per menit");
        if ($aturan->melindungi()) {
          return self::tolak($request, 429, 'Terlalu banyak permintaan', 'Tunggu sebentar, lalu muat ulang halaman ini.', ['Retry-After' => 60 - now()->second]);
        }
      }

      $catatan->temuan = app(Detektor::class)->alamat($request);
      if ($catatan->temuan && ! $catatan->temuan->bilaTidakAda && $aturan->melindungi()) {
        return self::tolakSerangan($request);
      }
    } catch (Throwable $galat) {
      report($galat);
    }

    return null;
  }
}
