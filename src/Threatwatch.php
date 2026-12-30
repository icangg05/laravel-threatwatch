<?php

namespace Threatwatch;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\File;
use Threatwatch\Models\Blokir;
use Throwable;

final class Threatwatch
{
  /** Versi paket ini. Harus sama dengan tag rilisnya. */
  public const VERSI = '1.5.18';

  /** Domain situs ini menurut APP_URL, dengan port bila ada. Kosong bila APP_URL belum diisi. */
  public static function domain(): string
  {
    $alamat = (array) parse_url((string) config('app.url'));

    return ($alamat['host'] ?? '') . (isset($alamat['host'], $alamat['port']) ? ":$alamat[port]" : '');
  }

  public static function aktif(): bool
  {
    return (bool) config('threatwatch.aktif');
  }

  /** Alamat di bawah dasbor ini, termasuk halaman loginnya. */
  public static function dasbor(Request $request): bool
  {
    $alamat = trim((string) config('threatwatch.alamat'), '/');

    return $request->is($alamat, "$alamat/*");
  }

  public static function folder(string $isi = ''): string
  {
    return storage_path('framework/threatwatch' . ($isi === '' ? '' : "/$isi"));
  }

  /** Buat folder datanya. Isinya milik satu server saja, jadi tidak ikut git. */
  public static function siapkan(string $isi = ''): void
  {
    File::ensureDirectoryExists(self::folder($isi));
    is_file(self::folder('.gitignore')) || File::put(self::folder('.gitignore'), "*\n");
  }

  /**
   * Untuk tautan "Keamanan" di menu admin aplikasi: halaman login dasbor, atau langsung dasbornya bila sudah masuk.
   * Alamatnya rahasia, jadi tampilkan hanya kepada admin yang memang mengurus keamanan.
   */
  public static function tautanMasuk(): string
  {
    return TautanMasuk::alamat();
  }

  /**
   * Untuk angka di menu admin aplikasi: IP yang diblokir otomatis dalam 24 jam terakhir, ditambah usulan blokir yang
   * belum diputuskan. 0 bila tabelnya belum ada.
   */
  public static function jumlahBaru(): int
  {
    try {
      return Blokir::whereNull('dilepas_pada')->where(fn ($q) => $q
        ->where(fn ($q) => $q->where('usulan', false)->where('sumber', '!=', 'manual')->where('dibuat_pada', '>=', now()->subDay()))
        ->orWhere('usulan', true))->count();
    } catch (Throwable) {
      return 0;
    }
  }
}
