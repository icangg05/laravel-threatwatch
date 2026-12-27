<?php

namespace Threatwatch\Console;

use Illuminate\Console\Command;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;
use Threatwatch\Notifikasi;
use Threatwatch\Pemeriksa;
use Threatwatch\Pengaturan;
use Threatwatch\Telegram;
use Threatwatch\Threatwatch;

final class Status extends Command
{
  protected $signature = 'threatwatch:status';

  protected $description = 'Keadaan Threatwatch: aktif, mode, serangan 24 jam, dan IP yang sedang diblokir';

  public function handle(Pengaturan $aturan, Telegram $telegram): int
  {
    $sehari = fn (string $jenis) => Kunjungan::where('jenis', $jenis)->where('waktu', '>=', now()->subDay())->count();
    $this->components->twoColumnDetail('Aktif', Threatwatch::aktif() ? 'ya' : 'tidak');
    $this->components->twoColumnDetail('Mode', (string) $aturan->ambil('mode'));
    $this->components->twoColumnDetail('Telegram', ! $telegram->siap() ? 'belum diatur' : (Notifikasi::keadaan()['galat'] ?? 'tersambung'));
    $this->components->twoColumnDetail('Serangan 24 jam', (string) $sehari('serangan'));
    $this->components->twoColumnDetail('Login gagal 24 jam', (string) $sehari('login_gagal'));

    $h = Pemeriksa::hasil();
    $this->components->twoColumnDetail('Pemeriksaan', $h === null ? 'belum pernah' : Pemeriksa::jumlahBahaya($h) . " berbahaya, {$h['jumlah_berubah']} kode berubah");

    $aktif = Blokir::aktif()->orderByDesc('id')->get();
    $this->components->twoColumnDetail('IP diblokir', (string) $aktif->count());
    foreach ($aktif->take(20) as $b) {
      $this->components->twoColumnDetail("  {$b->nama()}", $b->alasan . ' · ' . ($b->sampai ? 'sampai ' . $b->sampai->setTimezone(config('threatwatch.zona_waktu'))->format('d/m H.i T') : 'permanen'));
    }

    return self::SUCCESS;
  }
}
