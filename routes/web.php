<?php

use Illuminate\Support\Facades\Route;
use Threatwatch\Http\Controllers\AsetController;
use Threatwatch\Http\Controllers\DasborController;
use Threatwatch\Http\Controllers\MasukController;
use Threatwatch\Http\Controllers\PembaruanController;
use Threatwatch\Http\Controllers\PemeriksaanController;
use Threatwatch\Http\Controllers\TelegramController;
use Threatwatch\Http\Middleware\IzinDasbor;
use Threatwatch\Pemeriksa;
use Threatwatch\TautanMasuk;

// Tanpa grup web: font tidak perlu session, dan jawabannya disimpan peramban setahun.
Route::get('/font/{nama}', AsetController::class)->withoutMiddleware('web')->name('font');

Route::middleware(IzinDasbor::class)->group(function () {
  Route::get('/bendera/{kode}', [AsetController::class, 'bendera'])->where('kode', '[A-Z]{2}')->name('bendera');
  Route::post('/keluar', [MasukController::class, 'keluar'])->name('keluar');
  Route::post('/sandi', [MasukController::class, 'gantiSandi'])->name('sandi');
  Route::post('/link', [MasukController::class, 'gantiLink'])->name('link');
  Route::post('/keluarkan-lain', [MasukController::class, 'keluarkanLain'])->name('keluarkan-lain');

  Route::controller(DasborController::class)->group(function () {
    Route::get('/', 'ringkasan')->name('ringkasan');
    Route::get('/angka', 'angka')->name('angka');
    Route::post('/htaccess', 'pasangHtaccess')->name('htaccess');
    Route::get('/lalu-lintas', 'laluLintas')->name('lalu-lintas');
    Route::get('/lalu-lintas/unduh', 'unduh')->name('lalu-lintas.unduh');
    Route::post('/lalu-lintas/blokir', 'blokirTercatat')->name('lalu-lintas.blokir');
    Route::get('/blokir', 'blokir')->name('blokir');
    Route::post('/blokir', 'simpanBlokir')->name('blokir.simpan');
    Route::post('/blokir/massal', 'massal')->name('blokir.massal');
    Route::post('/blokir/{id}/permanen', 'permanen')->whereNumber('id')->name('blokir.permanen');
    Route::post('/blokir/{id}/lepas', 'lepas')->whereNumber('id')->name('blokir.lepas');
    Route::get('/pengaturan', 'pengaturan')->name('pengaturan');
    Route::post('/pengaturan', 'simpanPengaturan')->name('pengaturan.simpan');
    Route::get('/notifikasi', 'notifikasi')->name('notifikasi');
    Route::get('/pemilik-ip', 'pemilikIp')->name('pemilik-ip');
  });

  Route::controller(PemeriksaanController::class)->prefix('pemeriksaan')->group(function () {
    Route::get('/', 'tampil')->name('pemeriksaan');
    Route::get('/unduh', 'unduh')->name('pemeriksaan.unduh');
    Route::post('/langkah', 'langkah')->name('pemeriksaan.langkah');
    Route::post('/versi/{apa}', 'versi')->whereIn('apa', Pemeriksa::VERSI)->name('pemeriksaan.versi');
    Route::post('/terima', 'terima')->name('pemeriksaan.terima');
    Route::post('/aman', 'aman')->name('pemeriksaan.aman');
    Route::post('/hapus', 'hapus')->name('pemeriksaan.hapus');
    Route::post('/pulihkan', 'pulihkan')->name('pemeriksaan.pulihkan');
  });

  Route::controller(PembaruanController::class)->prefix('pemeriksaan/pembaruan')->name('pembaruan.')->group(function () {
    Route::get('/', 'keadaan')->name('keadaan');
    Route::get('/composer.lock', 'unduhLock')->name('lock');
    Route::post('/rencana', 'rencana')->name('rencana');
    Route::post('/pasang', 'pasang')->name('pasang');
    Route::post('/kembalikan', 'kembalikan')->name('kembalikan');
    Route::post('/tutup', 'tutup')->name('tutup');
  });

  Route::controller(TelegramController::class)->prefix('notifikasi')->name('notifikasi.')->group(function () {
    Route::post('/', 'simpan')->name('simpan');
    Route::post('/uji', 'uji')->name('uji');
    Route::post('/putus', 'putus')->name('putus');
  });
});

// Halaman login. Alamatnya memuat token rahasia; token yang salah mendapat 404.
Route::controller(MasukController::class)->where(['token' => '[A-Za-z0-9]{' . TautanMasuk::PANJANG . '}'])->group(function () {
  Route::get('/{token}', 'form')->name('masuk');
  Route::post('/{token}', 'masuk')->name('masuk.kirim');
});
