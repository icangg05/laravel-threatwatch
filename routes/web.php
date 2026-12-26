<?php

use Illuminate\Support\Facades\Route;
use Threatwatch\Http\Controllers\DasborController;
use Threatwatch\Http\Controllers\MasukController;
use Threatwatch\Http\Middleware\IzinDasbor;

Route::get('/masuk', [MasukController::class, 'form'])->name('masuk');
Route::post('/masuk', [MasukController::class, 'masuk'])->name('masuk.kirim');

Route::middleware(IzinDasbor::class)->group(function () {
  Route::post('/keluar', [MasukController::class, 'keluar'])->name('keluar');
  Route::post('/sandi', [MasukController::class, 'gantiSandi'])->name('sandi');

  Route::controller(DasborController::class)->group(function () {
    Route::get('/', 'ringkasan')->name('ringkasan');
    Route::get('/lalu-lintas', 'laluLintas')->name('lalu-lintas');
    Route::get('/blokir', 'blokir')->name('blokir');
    Route::post('/blokir', 'simpanBlokir')->name('blokir.simpan');
    Route::post('/blokir/{id}/permanen', 'permanen')->whereNumber('id')->name('blokir.permanen');
    Route::post('/blokir/{id}/lepas', 'lepas')->whereNumber('id')->name('blokir.lepas');
    Route::get('/pengaturan', 'pengaturan')->name('pengaturan');
    Route::post('/pengaturan', 'simpanPengaturan')->name('pengaturan.simpan');
    Route::get('/pemilik-ip', 'pemilikIp')->name('pemilik-ip');
  });
});
