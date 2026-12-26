<?php

namespace Threatwatch\Console;

use Illuminate\Console\Command;
use Threatwatch\DaftarBlokir;

final class Blokir extends Command
{
  protected $signature = 'threatwatch:block {ip} {--jam= : Lama blokir dalam jam; tanpa ini permanen} {--alasan=Blokir manual}';

  protected $description = 'Blokir satu IP di seluruh situs';

  public function handle(DaftarBlokir $daftar): int
  {
    $jam = $this->option('jam');
    $tolak = $daftar->blokir($this->argument('ip'), $jam ? (int) ($jam * 3600) : null, $this->option('alasan'), 'manual', 'artisan');
    $tolak ? $this->components->error($tolak) : $this->components->info($this->argument('ip') . ' diblokir' . ($jam ? " $jam jam." : ' permanen.'));

    return $tolak ? self::FAILURE : self::SUCCESS;
  }
}
