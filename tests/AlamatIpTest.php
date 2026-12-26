<?php

namespace Threatwatch\Tests;

use Illuminate\Http\Request;
use PHPUnit\Framework\Attributes\DataProvider;
use Threatwatch\AlamatIp;

class AlamatIpTest extends TestCase
{
  public static function permintaan(): array
  {
    return [
      'langsung' => ['36.85.1.2', [], '36.85.1.2'],
      'header karangan diabaikan' => ['36.85.1.2', ['X-Forwarded-For' => '8.8.8.8', 'CF-Connecting-IP' => '8.8.4.4'], '36.85.1.2'],
      'lewat Cloudflare' => ['172.64.1.1', ['CF-Connecting-IP' => '36.85.1.2'], '36.85.1.2'],
      'Cloudflare IPv6' => ['172.64.1.1', ['CF-Connecting-IP' => '2404:c0:1:2:3:4:5:6'], '2404:c0:1:2:3:4:5:6'],
      'proxy lokal' => ['172.18.0.1', ['X-Forwarded-For' => '36.85.1.2'], '36.85.1.2'],
      'proxy lokal, kiri karangan' => ['127.0.0.1', ['X-Forwarded-For' => '8.8.8.8, 36.85.1.2'], '36.85.1.2'],
      'Cloudflare lalu proxy lokal' => ['127.0.0.1', ['X-Forwarded-For' => '36.85.1.2, 172.64.1.1', 'CF-Connecting-IP' => '36.85.1.2'], '36.85.1.2'],
      'header rusak' => ['127.0.0.1', ['X-Forwarded-For' => "' OR 1=1"], '127.0.0.1'],
      'IPv4 dalam IPv6' => ['::ffff:36.85.1.2', [], '36.85.1.2'],
    ];
  }

  #[DataProvider('permintaan')]
  public function test_ip_asli_pengunjung(string $pengirim, array $kepala, string $asli): void
  {
    $r = Request::create('/', server: ['REMOTE_ADDR' => $pengirim]);
    $r->headers->add($kepala);

    $this->assertSame($asli, AlamatIp::dari($r));
  }

  public function test_ipv6_dihitung_per_jaringan(): void
  {
    $this->assertSame('2404:c0:1:2', AlamatIp::jaring('2404:c0:1:2:aaaa::1'));
    $this->assertSame('2404:c0:0:0', AlamatIp::jaring('2404:c0::1'));
    $this->assertSame('36.85.1.2', AlamatIp::jaring('36.85.1.2'));
  }
}
