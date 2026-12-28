<?php

namespace Threatwatch;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;

/**
 * Pemilik jaringan sebuah IP dari RDAP, daftar resmi pembagian alamat IP dunia. Yang tercatat di sana penyedia
 * jaringannya (operator, perusahaan server), bukan orang yang sedang memakainya. Hasilnya diingat sehari.
 */
final class PemilikIp
{
  /** @return array{pemilik?: string, jaringan?: string, negara?: string, rentang?: string}|null null = tidak bisa ditanyakan */
  public function cari(string $ip): ?array
  {
    if (is_array($ada = Cache::get("threatwatch:pemilik-ip:$ip"))) {
      return $ada;
    }

    $data = rescue(fn () => Http::timeout(8)->acceptJson()->get("https://rdap.org/ip/$ip")->throw()->json(), report: false);
    if (! $data) {
      return null;
    }

    if (in_array($data['startAddress'] ?? '', ['0.0.0.0', '::'], true)) {
      $data = []; // seluruh internet: registrinya belum mencatat IP ini
    }

    $jaringan = $data['name'] ?? null;
    $hasil = array_filter([
      'pemilik' => $this->perusahaan($data),
      'jaringan' => $jaringan,
      'negara' => Tampilan::negara($data['country'] ?? null) ?? $data['country'] ?? null,
      'rentang' => isset($data['startAddress'], $data['endAddress']) ? "{$data['startAddress']} – {$data['endAddress']}" : null,
    ]);
    Cache::put("threatwatch:pemilik-ip:$ip", $hasil, 86400);

    return $hasil;
  }

  /**
   * Pemegang haknya, atau baris pertama keterangannya: di Asia Pasifik nama perusahaan hanya ditulis di sana, sedangkan
   * kontaknya nama petugas teknis, yang tidak boleh disangka pemiliknya.
   */
  private function perusahaan(array $data): ?string
  {
    foreach ($data['entities'] ?? [] as $e) {
      $kartu = collect($e['vcardArray'][1] ?? [])->mapWithKeys(fn ($isi) => [$isi[0] => $isi[3] ?? null]);
      if (in_array('registrant', $e['roles'] ?? [], true) && $kartu->get('kind') !== 'individual' && is_string($kartu->get('fn'))) {
        return $kartu->get('fn');
      }
    }

    $keterangan = collect($data['remarks'] ?? [])->first(fn ($r) => in_array($r['title'] ?? 'description', ['description', ''], true));

    return $keterangan['description'][0] ?? null;
  }
}
