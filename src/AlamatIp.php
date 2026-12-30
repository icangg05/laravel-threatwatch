<?php

namespace Threatwatch;

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * IP asli pengunjung, tanpa bergantung pada TrustProxies aplikasi: banyak aplikasi memakai trustProxies('*'), sehingga
 * siapa pun bisa mengarang IP-nya lewat header X-Forwarded-For lalu lolos dari blokir, atau membuat orang lain terblokir.
 */
final class AlamatIp
{
  /**
   * REMOTE_ADDR tidak bisa dikarang. Header hanya dibaca bila pengirimnya proxy yang dikenal: proxy di jaringan sendiri
   * (Nginx, Docker) untuk X-Forwarded-For, dan jaringan Cloudflare untuk CF-Connecting-IP.
   */
  public static function dari(Request $request): string
  {
    $ip = self::baku((string) $request->server('REMOTE_ADDR')) ?? '0.0.0.0';

    if (self::lokal($ip)) {
      // Dari kanan: alamat paling kanan ditambahkan proxy kita sendiri, sisanya bisa karangan pengirim.
      foreach (array_reverse(explode(',', (string) $request->headers->get('X-Forwarded-For'))) as $calon) {
        $calon = self::baku(trim($calon));
        if ($calon === null || ! self::lokal($calon)) {
          $ip = $calon ?? $ip;
          break;
        }
      }
    }

    return self::cloudflare($ip) ? self::baku((string) $request->headers->get('CF-Connecting-IP')) ?? $ip : $ip;
  }

  /**
   * Kode negara pengirimnya menurut Cloudflare, atau "T1" untuk jaringan Tor; null = tidak diketahui. Yang membuka server ini
   * tanpa lewat Cloudflare bisa mengarangnya, jadi hanya dipakai untuk memperketat, tidak pernah untuk melonggarkan.
   */
  public static function negara(Request $request): ?string
  {
    $kode = (string) $request->headers->get('CF-IPCountry');

    return preg_match('/^([A-Z]{2}|T1)$/', $kode) && $kode !== 'XX' ? $kode : null;
  }

  /** Penulisan baku (IPv6 ringkas, IPv4 di dalam IPv6 menjadi IPv4), atau null bila bukan IP. */
  public static function baku(string $ip): ?string
  {
    $biner = filter_var($ip, FILTER_VALIDATE_IP) ? inet_pton($ip) : false;
    if ($biner === false) {
      return null;
    }

    return inet_ntop(str_starts_with($biner, str_repeat("\0", 10) . "\xff\xff") && strlen($biner) === 16 ? substr($biner, 12) : $biner);
  }

  /**
   * Yang dihitung dan diblokir sebagai satu pengunjung. IPv4: alamatnya. IPv6: awalan /64 (empat kelompok pertama), karena
   * setiap perangkat di satu wifi punya alamat IPv6 sendiri yang berganti-ganti.
   */
  public static function jaring(string $ip): string
  {
    return str_contains($ip, ':')
      ? implode(':', array_map(dechex(...), array_slice(array_values(unpack('n8', inet_pton($ip))), 0, 4)))
      : $ip;
  }

  /** Tulisannya di dasbor: IPv6 diblokir satu jaringan, jadi ditampilkan sebagai jaringannya. */
  public static function nama(string $ip): string
  {
    return str_contains($ip, ':') ? self::jaring($ip) . '::/64' : $ip;
  }

  public static function lokal(string $ip): bool
  {
    return ! filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
  }

  public static function cloudflare(string $ip): bool
  {
    return IpUtils::checkIp($ip, (array) config('threatwatch.cloudflare'));
  }

  /** Nama host yang hanya ada di komputer atau jaringan pengembangnya, bukan alamat situs yang dibuka umum. */
  public static function komputerSendiri(string $host): bool
  {
    return $host === 'localhost' || preg_match('~\.(test|local|localhost)$~', $host) || (self::baku($host) && self::lokal($host));
  }
}
