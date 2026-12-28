<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
  public function up(): void
  {
    Schema::table('threatwatch_kunjungan', function (Blueprint $t) {
      $t->boolean('memblokir')->default(false)->after('jenis'); // kejadian inilah yang membuat IP-nya diblokir otomatis
    });
  }

  public function down(): void
  {
    Schema::table('threatwatch_kunjungan', fn (Blueprint $t) => $t->dropColumn('memblokir'));
  }
};
