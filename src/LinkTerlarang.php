<?php

namespace Threatwatch;

use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;

/**
 * Link yang memblokir pengunjungnya sejak percobaan pertama (Pengaturan → Link terlarang), karena tidak ada alasan baik untuk
 * membukanya. Tanda * berarti apa saja; tanpa * hanya link itu sendiri. Seperti pola di Detektor, baru berlaku bila
 * halamannya memang tidak ada. Daftarnya kosong sampai diisi admin.
 */
final class LinkTerlarang
{
  /** Dokumen di folder unggahan WordPress: tautannya masih beredar di situs lain dan di mesin pencari. */
  private const DOKUMEN_LAMA = '~/wp-content/uploads/.+\.(pdf|docx?|xlsx?|pptx?|zip|rar|heic)$~';

  public function __construct(private Pengaturan $aturan) {}

  /** @param  string  $jalur  huruf kecil dan sudah diuraikan (Detektor) */
  public function kena(string $jalur): bool
  {
    $jalur = rtrim(preg_replace('~/{2,}~', '/', $jalur), '/');
    // Dimuat sendiri oleh halaman lama atau tautan lama: hanya kena bila akhirannya memang ditulis di daftar.
    $akhiran = preg_match(Penilai::PELENGKAP, $jalur) || preg_match(self::DOKUMEN_LAMA, $jalur) ? strrchr($jalur, '.') : '';

    foreach (array_map(self::baku(...), (array) $this->aturan->ambil('link_terlarang')) as $link) {
      if (Str::is($link, $jalur) && str_ends_with($link, $akhiran)) {
        return true;
      }
    }

    return false;
  }

  /** Bentuk yang disimpan dan dibandingkan: tanpa domain, query, huruf besar, garis miring ganda, dan garis miring di akhir. */
  public static function baku(string $link): string
  {
    $link = preg_replace(['~^\s*https?://[^/]*~i', '~[?#].*$~s', '~/{2,}~'], ['', '', '/'], strtolower(rawurldecode($link)));
    $link = rtrim(trim($link), '/');

    return str_starts_with($link, '/') || str_starts_with($link, '*') ? $link : "/$link";
  }

  /** Link ini tidak boleh dipakai karena …; null = boleh. */
  public static function tolak(string $link): ?string
  {
    // "*.pdf" sama luasnya dengan "*": setiap dokumen yang hilang akan memblokir pembacanya.
    $inti = str_replace(['*', '/'], '', preg_replace('~\*\.\w+$~', '', $link));
    if (strlen($inti) < (str_contains($link, '*') ? 3 : 1)) {
      return "\"$link\" terlalu luas: pengunjung biasa yang salah alamat akan ikut diblokir.";
    }

    foreach (Route::getRoutes()->getRoutes() as $rute) {
      foreach (['', '/x'] as $pilihan) {
        $halaman = '/' . trim(preg_replace(['~/?\{[^}]+\?\}~', '~\{[^}]+\}~'], [$pilihan, 'x'], $rute->uri()), '/');
        if (Str::is($link, strtolower($halaman))) {
          return "\"$link\" mengenai halaman yang ada di situs ini (/{$rute->uri()}), jadi pengunjung yang salah ketik akan ikut diblokir.";
        }
      }
    }

    return null;
  }
}
