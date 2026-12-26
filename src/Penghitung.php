<?php

namespace Threatwatch;

use Illuminate\Support\Facades\File;

/**
 * Hitungan per menit tanpa database: satu berkas per pengunjung, satu byte per kejadian. Folder menit yang lewat dibuang
 * saat menit baru dimulai, jadi tidak menumpuk dan tidak perlu cron.
 */
final class Penghitung
{
  public function tambah(string $nama, string $jaring): int
  {
    $induk = Threatwatch::folder('hitung');
    $folder = $induk . '/' . gmdate('YmdHi');

    if (! is_dir($folder)) {
      Threatwatch::siapkan('hitung');
      File::makeDirectory($folder, recursive: true, force: true);
      foreach (File::directories($induk) as $lama) {
        basename($lama) < basename($folder) && File::deleteDirectory($lama);
      }
    }

    $berkas = "$folder/$nama-" . md5($jaring);
    if (@file_put_contents($berkas, '.', FILE_APPEND) === false) {
      return 0;
    }
    clearstatcache(true, $berkas);

    return (int) @filesize($berkas);
  }
}
