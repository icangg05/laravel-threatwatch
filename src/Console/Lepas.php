<?php

namespace Threatwatch\Console;

use Illuminate\Console\Command;
use Threatwatch\DaftarBlokir;

final class Lepas extends Command
{
  protected $signature = 'threatwatch:unblock {ip}';

  protected $description = 'Lepas blokir satu IP';

  public function handle(DaftarBlokir $daftar): int
  {
    $daftar->lepas($this->argument('ip'), 'artisan');
    $this->components->info("Blokir {$this->argument('ip')} dilepas.");

    return self::SUCCESS;
  }
}
