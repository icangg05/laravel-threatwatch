<?php

namespace Threatwatch;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Routing\Route;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use ReflectionClass;
use Symfony\Component\Finder\Finder;
use Throwable;

/**
 * Apakah aplikasinya sudah menahan salah sandi berulang? Bila sudah (Breeze, Fortify, Filament, atau buatan sendiri),
 * Threatwatch tidak menambah penahan kedua dengan angka dan pesan yang berbeda.
 */
final class PenahanAplikasi
{
  private const TANDA = '~RateLimit|Throttl|tooManyAttempts~i';

  private const LOGIN = '~(Auth::|auth\([^)]*\)->|guard->)(guard\([^)]*\)->)?(attempt|once)\(|->attemptWhen\(|use AuthenticatesUsers|new Failed\(~';

  /** Batas rute yang masih pantas disebut penahan login; throttle umum situs biasanya puluhan sampai ratusan. */
  private const BATAS_LOGIN = 10;

  /** Login yang sedang berjalan: dilihat dari rute dan kode yang benar-benar dilewatinya. */
  public static function berjalan(): bool
  {
    $rute = request()->route();
    if ($rute instanceof Route && self::ruteMenahan($rute)) {
      return true;
    }

    foreach (debug_backtrace(DEBUG_BACKTRACE_PROVIDE_OBJECT | DEBUG_BACKTRACE_IGNORE_ARGS) as $langkah) {
      $kelas = isset($langkah['object']) ? $langkah['object']::class : $langkah['class'] ?? null;
      if ($kelas === Route::class) {
        break; // Di luar ini middleware dan kernel, bukan lagi kode loginnya.
      }
      if (($kelas && self::kelasMenahan($kelas)) || self::berkasMenahan($langkah['file'] ?? null)) {
        return true;
      }
    }

    return false;
  }

  /**
   * Untuk laporan threatwatch:install dan dasbor: setiap tempat login di aplikasi, dan apakah sudah ditahan.
   *
   * @return array<string, bool>
   */
  public static function telusuri(): array
  {
    $hasil = [];
    class_exists(\Filament\Facades\Filament::class) && $hasil['Filament'] = true;
    class_exists(\Laravel\Fortify\Fortify::class) && $hasil['Laravel Fortify'] = true;

    $folder = array_filter([app_path(), resource_path('views'), base_path('routes')], is_dir(...));
    foreach ($folder ? Finder::create()->files()->in($folder)->name('*.php')->contains(self::LOGIN)->sortByName() : [] as $berkas) {
      $hasil[Str::after($berkas->getRealPath(), base_path() . '/')] = self::berkasMenahan($berkas->getRealPath());
    }

    foreach (app('router')->getRoutes() as $rute) {
      $berkas = in_array(false, $hasil, true) && $rute->getControllerClass() && class_exists($rute->getControllerClass())
        ? Str::after((string) (new ReflectionClass($rute->getControllerClass()))->getFileName(), base_path() . '/') : null;
      if ($berkas !== null && ($hasil[$berkas] ?? null) === false && in_array('POST', $rute->methods(), true) && self::ruteMenahan($rute)) {
        $hasil[$berkas] = true;
      }
    }

    return $hasil;
  }

  private static function ruteMenahan(Route $rute): bool
  {
    foreach (app('router')->gatherRouteMiddleware($rute) as $middleware) {
      if (! is_string($middleware) || ! preg_match('~Throttle\w*(?::([^,]+))?~', $middleware, $cocok)) {
        continue;
      }

      $isi = $cocok[1] ?? '60';
      $batas = ctype_digit($isi[0]) ? [(int) $isi] : [];
      if ($batas === [] && $pembatas = RateLimiter::limiter($isi)) {
        try {
          $batas = array_map(fn ($b) => $b instanceof Limit ? $b->maxAttempts : PHP_INT_MAX, Arr::wrap($pembatas(request())));
        } catch (Throwable) {
          // Pembatasnya butuh permintaan sungguhan.
        }
      }
      if ($batas !== [] && min($batas) <= self::BATAS_LOGIN) {
        return true;
      }
    }

    return false;
  }

  private static function kelasMenahan(string $kelas): bool
  {
    if (preg_match('~^(Illuminate|Symfony|Livewire|Threatwatch)\\\\~', $kelas) || ! class_exists($kelas, false)) {
      return false;
    }

    foreach ([$kelas, ...array_values(class_parents($kelas)), ...array_values(class_uses_recursive($kelas))] as $nama) {
      if (preg_match(self::TANDA, $nama) || self::berkasMenahan((new ReflectionClass($nama))->getFileName() ?: null)) {
        return true;
      }
    }

    return false;
  }

  /** Hanya berkas milik aplikasi, termasuk hasil kompilasi komponen satu berkas di storage. */
  private static function berkasMenahan(?string $berkas): bool
  {
    return $berkas !== null && ! str_contains('/' . Str::after($berkas, base_path() . '/'), '/vendor/') && ! str_starts_with($berkas, dirname(__DIR__) . '/src/')
      && is_file($berkas) && preg_match(self::TANDA, (string) file_get_contents($berkas)) === 1;
  }
}
