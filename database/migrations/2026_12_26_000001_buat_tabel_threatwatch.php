<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
  public function up(): void
  {
    Schema::create('threatwatch_kunjungan', function (Blueprint $t) {
      $t->id();
      $t->dateTime('waktu')->index();
      $t->string('ip', 45);
      $t->string('jaring', 45);               // IPv4 = alamatnya, IPv6 = awalan /64
      $t->char('negara', 2)->nullable();      // dari Cloudflare
      $t->string('metode', 10);
      $t->string('alamat', 500);
      $t->unsignedSmallInteger('status');
      $t->string('jenis', 20)->nullable();    // Threatwatch\Models\Kunjungan::JENIS; null = kunjungan biasa
      $t->string('aturan', 100)->nullable();
      $t->string('rincian', 300)->nullable();
      $t->string('pengguna', 150)->nullable();
      $t->string('agen', 255)->nullable();
      $t->index(['jenis', 'waktu']);
      $t->index(['jaring', 'jenis', 'waktu']);
    });

    Schema::create('threatwatch_blokir', function (Blueprint $t) {
      $t->id();
      $t->string('ip', 45);
      $t->string('jaring', 45)->index();
      $t->string('alasan', 150);
      $t->string('sumber', 20);               // otomatis, login, manual
      $t->string('oleh', 150)->nullable();
      $t->boolean('usulan')->default(false);  // mode pantau: seharusnya diblokir, tetapi belum
      $t->dateTime('dibuat_pada');
      $t->dateTime('sampai')->nullable();     // null = permanen
      $t->dateTime('dilepas_pada')->nullable();
      $t->string('dilepas_oleh', 150)->nullable();
    });

    Schema::create('threatwatch_pengaturan', function (Blueprint $t) {
      $t->string('kunci', 50)->primary();
      $t->text('nilai');
    });
  }

  public function down(): void
  {
    Schema::dropIfExists('threatwatch_pengaturan');
    Schema::dropIfExists('threatwatch_blokir');
    Schema::dropIfExists('threatwatch_kunjungan');
  }
};
