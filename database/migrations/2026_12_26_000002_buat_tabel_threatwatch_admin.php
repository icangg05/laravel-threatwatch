<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
  /** Akun dasbor Threatwatch, terpisah dari akun aplikasi. Dibuat php artisan threatwatch:install. */
  public function up(): void
  {
    Schema::create('threatwatch_admin', function (Blueprint $t) {
      $t->id();
      $t->string('username', 100)->unique();
      $t->string('password');
      $t->boolean('sandi_awal')->default(true);
      $t->dateTime('masuk_pada')->nullable();
      $t->dateTime('dibuat_pada');
    });
  }

  public function down(): void
  {
    Schema::dropIfExists('threatwatch_admin');
  }
};
