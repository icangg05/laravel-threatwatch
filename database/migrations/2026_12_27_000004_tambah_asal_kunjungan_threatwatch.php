<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
  public function up(): void
  {
    Schema::table('threatwatch_kunjungan', function (Blueprint $t) {
      $t->string('asal', 255)->nullable()->after('alamat'); // halaman tempat formnya berada, hanya untuk kiriman form
    });
  }

  public function down(): void
  {
    Schema::table('threatwatch_kunjungan', fn (Blueprint $t) => $t->dropColumn('asal'));
  }
};
