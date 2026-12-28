<?php

namespace Threatwatch\Console;

use Illuminate\Console\Command;
use Threatwatch\Htaccess;
use Threatwatch\Notifikasi;
use Threatwatch\Pemeriksa;
use Threatwatch\PemeriksaBerkas;
use Threatwatch\PemeriksaKesehatan;

/** Memeriksa berkas, celah paket, dan versi Threatwatch sekaligus. Berakhir dengan kode 1 bila ada yang berbahaya, supaya bisa dipakai di cron. */
final class Periksa extends Command
{
  protected $signature = 'threatwatch:scan {--terima : Setujui semua kode yang berubah, mis. setelah mengunggah pembaruan}';

  protected $description = 'Cari webshell, sisipan judi online, kode yang berubah, dan paket bercelah';

  public function handle(Pemeriksa $pemeriksa, Notifikasi $notifikasi, Htaccess $htaccess): int
  {
    // Terminal tidak tahu folder mana yang dibuka pengunjung; situsnya sendiri yang menjawab.
    $web = Pemeriksa::hasil() ? null : ($htaccess->tanya()['folder'] ?? null);
    $kerja = null;
    do {
      if (! $langkah = $pemeriksa->langkah(5, $web)) {
        $this->components->error('Folder storage/framework/threatwatch tidak bisa ditulis.');

        return self::FAILURE;
      }
      $kerja === $langkah['kerja'] || $this->line("  {$langkah['kerja']}…");
      $kerja = $langkah['kerja'];
    } while (! $langkah['selesai']);

    if ($this->option('terima')) {
      $this->components->info($pemeriksa->terima() . ' berkas yang berubah disetujui.');
    }
    $notifikasi->kirim();

    $h = Pemeriksa::hasil();
    $h['galat'] === null || $this->components->error($h['galat']);
    $this->components->twoColumnDetail('Berkas diperiksa', number_format($h['banyak'], 0, ',', '.'));
    $this->components->twoColumnDetail('Berbahaya', (string) Pemeriksa::jumlahBahaya($h));
    foreach (array_slice($h['bahaya'], 0, 20) as $b) {
      $this->components->twoColumnDetail("  {$b['berkas']}", PemeriksaBerkas::LABEL[$b['jenis']]);
    }
    $this->components->twoColumnDetail('Kode berubah', (string) $h['jumlah_berubah']);
    foreach (array_slice($h['berubah'], 0, 20) as [$berkas, $apa]) {
      $this->components->twoColumnDetail("  $berkas", $apa);
    }
    foreach (PemeriksaKesehatan::daftar(Pemeriksa::luar()) as $k) {
      $k['keadaan'] === 'baik' || $this->components->twoColumnDetail($k['judul'], $k['isi']);
    }

    return $h['bahaya'] ? self::FAILURE : self::SUCCESS;
  }
}
