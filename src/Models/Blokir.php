<?php

namespace Threatwatch\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;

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

  /** IPv6 diblokir satu jaringan, jadi ditampilkan sebagai jaringannya. */
  public function nama(): string
  {
    return str_contains($this->ip, ':') ? "{$this->jaring}::/64" : $this->ip;
  }
}
