<?php

use Illuminate\Support\Facades\Route;
use Threatwatch\Http\Controllers\DasborController;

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
