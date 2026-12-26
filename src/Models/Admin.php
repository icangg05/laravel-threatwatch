<?php

namespace Threatwatch\Models;

use Illuminate\Database\Eloquent\Model;

/** Akun dasbor. Lihat Threatwatch\Akun. */
class Admin extends Model
{
  protected $table = 'threatwatch_admin';

  protected $guarded = [];

  protected $hidden = ['password'];

  public $timestamps = false;

  protected $casts = ['sandi_awal' => 'boolean', 'masuk_pada' => 'datetime', 'dibuat_pada' => 'datetime'];
}
