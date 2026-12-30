<?php

namespace Threatwatch\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Threatwatch\AlamatIp;

/** Riwayat blokir. Yang benar-benar menolak pengunjung adalah berkasnya (Threatwatch\DaftarBlokir). */
class Blokir extends Model
{
  protected $table = 'threatwatch_blokir';

  protected $guarded = [];

  public $timestamps = false;

  protected $casts = [
    'usulan' => 'boolean',
    'dibuat_pada' => 'datetime',
    'sampai' => 'datetime',
    'dilepas_pada' => 'datetime',
  ];

  public function scopeAktif(Builder $q): void
  {
    $q->where('usulan', false)->whereNull('dilepas_pada')
      ->where(fn (Builder $q) => $q->whereNull('sampai')->orWhere('sampai', '>', now()));
  }

  public function berlaku(): bool
  {
    return ! $this->usulan && $this->dilepas_pada === null && ($this->sampai === null || $this->sampai->isFuture());
  }

  public function nama(): string
  {
    return AlamatIp::nama($this->ip);
  }
}
