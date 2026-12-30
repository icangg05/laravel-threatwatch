<?php

namespace Threatwatch;

use Carbon\CarbonInterface;
use Illuminate\Support\HtmlString;
use Threatwatch\Models\Blokir;

/** Pembantu halaman dasbor: penulisan waktu, bendera, serta CSS dan JS yang disisipkan langsung (tanpa berkas yang perlu di-publish). */
final class Tampilan
{
  public static function berkas(string $nama): string
  {
    return (string) file_get_contents(dirname(__DIR__) . "/resources/$nama");
  }

  /** Logo Threatwatch, ditanam di halaman; juga dipakai sebagai ikon tab. */
  public static function logo(): string
  {
    return 'data:image/svg+xml;base64,' . base64_encode(self::berkas('logo.svg'));
  }

  /**
   * Bendera negara sebuah IP. Gambarnya ditanam di halaman, bukan emoji (Windows tidak punya emoji bendera) dan bukan
   * permintaan tersendiri (daftar 50 baris tidak boleh ikut menghabiskan batas permintaan per menit).
   */
  public static function bendera(?string $kode): HtmlString
  {
    static $jadi = [];

    return $jadi[$kode ?? ''] ??= (function () use ($kode) {
      $negara = self::negara($kode);
      if ($kode === 'T1') {
        return new HtmlString("<span class=\"bendera tor\" role=\"img\" aria-label=\"$negara\" title=\"$negara\">Tor</span>");
      }
      if ($negara === null) {
        return new HtmlString('<span class="bendera" role="img" aria-label="Negara tidak diketahui" title="Negara tidak diketahui">'
          . view('threatwatch::ikon', ['nama' => 'bumi'])->render() . '</span>');
      }

      return new HtmlString(sprintf('<img class="bendera" src="data:image/svg+xml;base64,%s" alt="%s" title="%2$s" width="20" height="14">',
        base64_encode(self::berkas("bendera/$kode.svg")), e($negara)));
    })();
  }

  /** Nama negara dari kode dua hurufnya, atau null bila tidak dikenal. "T1" (AlamatIp::negara) bukan negara, jadi tidak ada di semuaNegara(). */
  public static function negara(?string $kode): ?string
  {
    return $kode === 'T1' ? 'Jaringan Tor' : self::semuaNegara()[$kode ?? ''] ?? null;
  }

  /** Kode semua negara yang namanya memuat tulisan ini. @return list<string> */
  public static function kodeNegara(string $cari): array
  {
    return array_keys(array_filter(self::semuaNegara() + ['T1' => 'Jaringan Tor'], fn (string $nama) => mb_stripos($nama, trim($cari)) !== false));
  }

  /** @return array<string, string> kode => nama */
  public static function semuaNegara(): array
  {
    static $negara = null;

    return $negara ??= require dirname(__DIR__) . '/resources/negara.php';
  }

  /** @return array<int, array{string, string}> kode => [nama resmi, arti] */
  public static function status(): array
  {
    static $status = null;

    return $status ??= require dirname(__DIR__) . '/resources/status.php';
  }

  /** "21.31.10 WITA", atau "25 Des 21.31 WITA" bila bukan hari ini. */
  public static function waktu(CarbonInterface $waktu): string
  {
    $waktu = $waktu->copy()->setTimezone(config('threatwatch.zona_waktu'))->locale('id');

    return $waktu->isSameDay(now(config('threatwatch.zona_waktu'))) ? $waktu->format('H.i.s T') : $waktu->translatedFormat('j M H.i') . $waktu->format(' T');
  }

  /** "27 Jan 2027" */
  public static function tanggal(CarbonInterface $waktu): string
  {
    return $waktu->copy()->setTimezone(config('threatwatch.zona_waktu'))->locale('id')->translatedFormat('j M Y');
  }

  /** Keadaan sebuah blokir sekarang: sampai kapan, atau sejak kapan sudah tidak berlaku. */
  public static function keadaan(Blokir $blokir): string
  {
    return match (true) {
      $blokir->dilepas_pada !== null => 'Blokirnya sudah dilepas ' . self::waktu($blokir->dilepas_pada),
      $blokir->sampai === null => 'Diblokir permanen',
      $blokir->berlaku() => 'Diblokir sampai ' . self::waktu($blokir->sampai),
      default => 'Blokirnya sudah habis ' . self::waktu($blokir->sampai),
    };
  }

  /** "1 hari 4 jam lagi", atau "Permanen". */
  public static function sisa(?CarbonInterface $sampai): string
  {
    if ($sampai === null) {
      return 'Permanen';
    }

    $menit = max(1, (int) ceil(now()->diffInSeconds($sampai) / 60));
    [$hari, $jam] = [intdiv($menit, 1440), intdiv($menit % 1440, 60)];

    return match (true) {
      $hari > 0 => "$hari hari" . ($jam ? " $jam jam" : ''),
      $jam > 0 => "$jam jam" . ($menit % 60 ? ' ' . $menit % 60 . ' menit' : ''),
      default => "$menit menit",
    } . ' lagi';
  }
}
