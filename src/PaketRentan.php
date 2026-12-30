<?php

namespace Threatwatch;

use Composer\Autoload\ClassLoader;
use Illuminate\Support\Facades\Http;
use ReflectionClass;
use Throwable;

/**
 * Paket PHP terpasang yang celahnya sudah diumumkan. Daftar celahnya dari packagist.org, sumber yang sama dengan `composer
 * audit`, tetapi tanpa composer: banyak hosting tidak menyediakannya. Yang dikirim hanya nama paket dari Packagist.
 */
final class PaketRentan
{
  private const SUMBER = 'https://packagist.org/api/security-advisories/';

  private const SESUDAH = '.0.1';

  private const TINGKAT = ['critical' => 3, 'high' => 3, 'medium' => 2, 'low' => 1];

  /** Nama tingkat untuk dasbor. */
  public const NAMA = [3 => 'Tinggi', 2 => 'Sedang', 1 => 'Rendah', 0 => 'Tidak disebut'];

  /**
   * Hasilnya null bila daftar celahnya tidak bisa ditanyakan. Tiap paket: nama, versi, aman (versi terdekat tanpa celah, null =
   * belum ada), tingkat (3 = tinggi), dan celah [id, judul, tingkat, tautan].
   *
   * @param  array<string, string>|null  $terpasang  nama => versi; null = yang terpasang di aplikasi ini
   * @return array{diperiksa: int, paket: list<array>}|null
   */
  public static function periksa(?array $terpasang = null): ?array
  {
    $terpasang ??= self::terpasang();
    if ($terpasang === []) {
      return null;
    }

    try {
      $jawab = Http::asForm()->connectTimeout(3)->timeout(15)->retry(3, 1000, throw: false)->withHeaders(['User-Agent' => 'laravel-threatwatch'])
        ->post(self::SUMBER, ['packages' => array_keys($terpasang)]);
      $semua = $jawab->successful() ? $jawab->json('advisories') : null;
    } catch (Throwable) {
      return null;
    }
    if (! is_array($semua)) {
      return null;
    }

    $paket = [];
    foreach ($semua as $nama => $celah) {
      if ($kena = isset($terpasang[$nama]) ? self::nilai($terpasang[$nama], (array) $celah) : null) {
        $paket[] = ['nama' => $nama, 'versi' => $terpasang[$nama]] + $kena;
      }
    }
    usort($paket, fn ($a, $b) => [$b['tingkat'], $a['nama']] <=> [$a['tingkat'], $b['nama']]);

    return ['diperiksa' => count($terpasang), 'paket' => $paket];
  }

  /** Paket dari Packagist yang terpasang, tanpa yang hanya untuk pengembangan. @return array<string, string> */
  public static function terpasang(?string $berkas = null): array
  {
    $berkas ??= dirname((string) (new ReflectionClass(ClassLoader::class))->getFileName()) . '/installed.json';
    $isi = is_file($berkas) ? (array) json_decode((string) file_get_contents($berkas), true) : [];
    $dev = array_flip((array) ($isi['dev-package-names'] ?? []));

    $paket = [];
    foreach ((array) ($isi['packages'] ?? []) as $p) {
      if (! isset($dev[$p['name']]) && str_contains((string) ($p['notification-url'] ?? ''), '//packagist.org/') && preg_match('~^v?(\d[\w.+-]*)$~', (string) ($p['version'] ?? ''), $m)) {
        $paket[$p['name']] = $m[1];
      }
    }

    return $paket;
  }

  /**
   * Versi amannya beda versi besar, mis. Laravel 8 yang celahnya baru ditutup di 12. Pembaruan sekali klik tidak pernah
   * memasangnya (stubs/pembaruan/pembaru.php), karena cara kerja paketnya bisa berubah.
   */
  public static function versiBesar(string $versi, ?string $aman): bool
  {
    return $aman !== null && (int) $versi !== (int) preg_replace('~^\D+~', '', $aman);
  }

  /** Apakah versi ini masuk rentang seperti ">=8.0.0,<8.8.1|>=7.0.0,<7.19.1"? */
  public static function kena(string $versi, string $rentang): bool
  {
    foreach (preg_split('~\s*\|\|?\s*~', trim($rentang)) as $satu) {
      if ($satu !== '' && collect(preg_split('~[\s,]+~', trim(preg_replace('~([<>=!])\s+~', '$1', $satu))))->every(fn ($syarat) => self::memenuhi($versi, $syarat))) {
        return true;
      }
    }

    return false;
  }

  /** @return array{aman: ?string, tingkat: int, celah: list<array>}|null null = tidak kena satu pun */
  private static function nilai(string $versi, array $celah): ?array
  {
    $celah = array_values(array_filter($celah, fn ($c) => is_string($c['affectedVersions'] ?? null)));
    $kena = array_values(array_filter($celah, fn ($c) => self::kena($versi, $c['affectedVersions'])));
    if ($kena === []) {
      return null;
    }

    $tingkat = fn (array $c) => self::TINGKAT[strtolower((string) ($c['severity'] ?? ''))] ?? 0;
    $kena = array_map(fn ($c) => [
      'id' => (string) ($c['cve'] ?? $c['advisoryId'] ?? ''),
      'judul' => (string) ($c['title'] ?? ''),
      'tingkat' => $tingkat($c),
      'tautan' => preg_match('~^https://~', (string) ($c['link'] ?? '')) ? $c['link'] : null,
    ], $kena);
    usort($kena, fn ($a, $b) => $b['tingkat'] <=> $a['tingkat']);

    return ['aman' => self::aman($versi, array_column($celah, 'affectedVersions')), 'tingkat' => $kena[0]['tingkat'], 'celah' => $kena];
  }

  /**
   * Versi terdekat yang tidak kena celah apa pun: naik ke batas atas rentangnya, diulang selama versi itu sendiri masih kena.
   *
   * @param  list<string>  $rentang
   */
  private static function aman(string $versi, array $rentang): ?string
  {
    for ($i = 0; $i < 50; $i++) {
      $batas = [];
      foreach ($rentang as $r) {
        foreach (preg_split('~\|\|?~', $r) as $satu) {
          if (self::kena($versi, $satu)) {
            // "<=3.1" berarti versi apa pun sesudah 3.1: diwakili 3.1.0.0.1.
            $batas[] = preg_match('~<(=?)\s*v?(\d[\w.+-]*)~', $satu, $m) ? ($m[1] ? self::baku($m[2]) . self::SESUDAH : $m[2]) : null;
          }
        }
      }
      if ($batas === []) {
        return str_ends_with($versi, self::SESUDAH) ? 'di atas ' . preg_replace('~(\.0)?\.0\.1$~', '', $versi) : $versi;
      }
      if (in_array(null, $batas, true)) {
        return null; // belum ada perbaikannya di jalur versi ini
      }
      usort($batas, version_compare(...));
      $versi = end($batas);
    }

    return null;
  }

  private static function memenuhi(string $versi, string $syarat): bool
  {
    if ($syarat === '*') {
      return true;
    }
    if (! preg_match('~^(>=|<=|!=|==|=|<|>)?v?(\d[\w.+-]*)$~', $syarat, $m)) {
      return false;
    }

    return version_compare(self::baku($versi), self::baku($m[2]), $m[1] ?: '==');
  }

  /** Empat angka, supaya 8.1 sama dengan 8.1.0. */
  private static function baku(string $versi): string
  {
    preg_match('~^(\d+(?:\.\d+)*)(.*)$~', $versi, $m);

    return implode('.', array_pad(explode('.', $m[1]), 4, '0')) . $m[2];
  }
}
