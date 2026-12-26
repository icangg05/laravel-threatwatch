<?php

namespace Threatwatch\Console;

use Illuminate\Console\Command;
use Threatwatch\TautanMasuk;

final class Tautan extends Command
{
  protected $signature = 'threatwatch:link {--baru : Ganti tokennya; link lama langsung tidak berlaku}';

  protected $description = 'Tampilkan link login dasbor (lupa link), atau buat yang baru';

  public function handle(): int
  {
    $this->option('baru') && TautanMasuk::baru();
    $this->line('  Link login  : <options=bold>' . TautanMasuk::alamat() . '</>');

    return self::SUCCESS;
  }
}
