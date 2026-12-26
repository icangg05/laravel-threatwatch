<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

/** Sejak versi 1.1 hanya kejadian yang dicatat; kunjungan biasa dari versi 1.0 dibuang supaya tidak ikut tampil. */
return new class extends Migration
{
  public function up(): void
  {
    DB::table('threatwatch_kunjungan')->whereNull('jenis')->delete();
  }
};
