<?php

namespace Threatwatch;

use Carbon\CarbonInterface;

/** Pembantu halaman dasbor: penulisan waktu, serta CSS dan JS yang disisipkan langsung (tanpa berkas yang perlu di-publish). */
final class Tampilan
{
  public static function berkas(string $nama): string
  {
    return (string) file_get_contents(dirname(__DIR__) . "/resources/$nama");
  }

  public static function waktu(CarbonInterface $waktu): string
  {
    $waktu = $waktu->copy()->setTimezone(config('threatwatch.zona_waktu'))->locale('id');

    return $waktu->isSameDay(now(config('threatwatch.zona_waktu'))) ? $waktu->format('H.i.s') : $waktu->translatedFormat('j M H.i');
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
