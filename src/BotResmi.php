<?php

namespace Threatwatch;

use Closure;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;

/**
 * Perayap mesin pencari yang asli. User-Agent mudah dikarang, jadi diperiksa lewat DNS dua arah seperti anjuran Google
 * dan Bing: nama milik IP itu harus berakhiran domain resminya, dan nama itu harus kembali ke IP yang sama.
 */
final class BotResmi
{
  /** Akhiran nama DNS resminya => mesin pencarinya. */
  private const DOMAIN = [
    // Bukan .googleusercontent.com: server sewaan siapa pun di Google Cloud juga memakai nama itu.
    '.googlebot.com' => 'Google',
    '.google.com' => 'Google',
    '.search.msn.com' => 'Bing',
    '.applebot.apple.com' => 'Apple',
    '.yandex.com' => 'Yandex',
    '.yandex.ru' => 'Yandex',
    '.yandex.net' => 'Yandex',
  ];

  /** Potongan User-Agent yang mengaku salah satunya. */
  public const MENGAKU = ['google', 'bing', 'applebot', 'yandex'];

  /**
   * @param  Closure(string): (string|false)|null  $namaDari  IP => nama
   * @param  Closure(string, string): list<string>|null  $ipDari  nama dan IP yang diperiksa => daftar IP milik nama itu
   */
  public function __construct(private ?Closure $namaDari = null, private ?Closure $ipDari = null)
  {
    $this->namaDari ??= gethostbyaddr(...);
    $this->ipDari ??= fn (string $nama, string $ip) => str_contains($ip, ':')
      ? array_column(@dns_get_record($nama, DNS_AAAA) ?: [], 'ipv6')
      : (gethostbynamel($nama) ?: []);
  }

  /** Mengaku perayap, dan memang benar. Pengunjung lain tidak perlu menunggu pemeriksaan DNS. */
  public function asli(string $ip, string $agen): bool
  {
    return Str::contains($agen, self::MENGAKU, true) && $this->milik($ip) !== null;
  }

  /** Mesin pencari pemilik IP ini, mis. "Bing"; null = bukan perayap resmi. */
  public function milik(string $ip): ?string
  {
    $nama = strtolower((string) ($this->namaDari)($ip));
    foreach (self::DOMAIN as $akhiran => $pemilik) {
      if (str_ends_with($nama, $akhiran)) {
        return in_array($ip, array_map(AlamatIp::baku(...), ($this->ipDari)($nama, $ip)), true) ? $pemilik : null;
      }
    }

    return null;
  }

  /**
   * Untuk label di dasbor: hasilnya diingat, dan setelah 2 detik tidak ada pemeriksaan DNS baru, supaya halamannya tetap
   * cepat terbuka. Sisanya diperiksa saat halaman dibuka lagi.
   *
   * @param  list<string>  $daftar
   * @return array<string, string> IP => mesin pencarinya, hanya yang asli
   */
  public function kenali(array $daftar): array
  {
    $mulai = microtime(true);
    $hasil = [];
    $ingatan = $daftar ? Cache::many(array_map(fn ($ip) => "threatwatch:bot:$ip", $daftar)) : [];
    foreach ($daftar as $ip) {
      $milik = $ingatan["threatwatch:bot:$ip"] ?? null;
      if ($milik === null && microtime(true) - $mulai < 2) {
        $milik = (string) $this->milik($ip);
        Cache::put("threatwatch:bot:$ip", $milik, $milik === '' ? 3600 : 86400);
      }
      if ((string) $milik !== '') {
        $hasil[$ip] = $milik;
      }
    }

    return $hasil;
  }
}
