<?php

namespace Threatwatch;

use Closure;

/**
 * Perayap mesin pencari yang asli. User-Agent mudah dikarang, jadi diperiksa lewat DNS dua arah seperti anjuran Google
 * dan Bing: nama milik IP itu harus berakhiran domain resminya, dan nama itu harus kembali ke IP yang sama.
 */
final class BotResmi
{
  private const DOMAIN = [
    // Bukan .googleusercontent.com: server sewaan siapa pun di Google Cloud juga memakai nama itu.
    'google' => ['.googlebot.com', '.google.com'],
    'bingbot' => ['.search.msn.com'],
    'applebot' => ['.applebot.apple.com'],
    'yandex' => ['.yandex.com', '.yandex.ru', '.yandex.net'],
    'duckduck' => ['.duckduckgo.com'],
  ];

  /**
   * @param  Closure(string): (string|false)|null  $namaDari  IP => nama
   * @param  Closure(string): list<string>|null  $ipDari  nama => daftar IP
   */
  public function __construct(private ?Closure $namaDari = null, private ?Closure $ipDari = null)
  {
    $this->namaDari ??= gethostbyaddr(...);
    $this->ipDari ??= fn (string $nama) => array_merge(
      gethostbynamel($nama) ?: [],
      array_column(@dns_get_record($nama, DNS_AAAA) ?: [], 'ipv6'),
    );
  }

  public function asli(string $ip, string $agen): bool
  {
    foreach (self::DOMAIN as $tanda => $akhiran) {
      if (stripos($agen, $tanda) === false) {
        continue;
      }
      $nama = strtolower((string) ($this->namaDari)($ip));
      foreach ($akhiran as $a) {
        if (str_ends_with($nama, $a)) {
          return in_array($ip, array_map(AlamatIp::baku(...), ($this->ipDari)($nama)), true);
        }
      }
    }

    return false;
  }
}
