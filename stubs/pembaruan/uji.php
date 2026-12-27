<?php

/*
 * Menyalakan aplikasinya dengan sebuah folder vendor, di proses tersendiri dan tanpa menyentuh cache milik situsnya.
 * php uji.php <folder proyek> <folder vendor> <folder sementara> <alamat situs>
 * Yang dibuka hanya halaman depan dan rute bernama login: rute lain bisa saja mengubah sesuatu saat dibuka.
 */

[, $dasar, $vendor, $sementara, $situs] = $argv;
is_dir("$sementara/tampilan") || mkdir("$sementara/tampilan", 0700, true);
$atur = ['COMPOSER_VENDOR_DIR' => $vendor, 'VIEW_COMPILED_PATH' => "$sementara/tampilan", 'SESSION_DRIVER' => 'array', 'MAIL_MAILER' => 'array'];
foreach (['PACKAGES', 'SERVICES', 'CONFIG', 'ROUTES', 'EVENTS'] as $nama) {
  $atur["APP_{$nama}_CACHE"] = "$sementara/" . strtolower($nama) . '.php';
}
foreach ($atur as $nama => $nilai) {
  putenv("$nama=$nilai");
  $_ENV[$nama] = $_SERVER[$nama] = $nilai;
}

$hasil = [];
register_shutdown_function(function () use (&$hasil) {
  $galat = error_get_last();
  if ($galat && in_array($galat['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true)) {
    $hasil['galat'] ??= $galat['message'];
  }
  echo "\n#TW#", json_encode($hasil, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES);
});

try {
  require "$vendor/autoload.php";
  $app = require "$dasar/bootstrap/app.php";
  $kernel = $app->make(Illuminate\Contracts\Http\Kernel::class);
  $minta = function (string $alamat) use ($situs) {
    $r = Illuminate\Http\Request::create(rtrim($situs, '/') . $alamat);
    $r->headers->set('User-Agent', 'Mozilla/5.0 Threatwatch');

    return $r;
  };
  $app->instance('request', $minta('/'));
  $kernel->bootstrap();
  $hasil['laravel'] = $app->version();
  $hasil['threatwatch'] = class_exists(Threatwatch\Threatwatch::class) ? Threatwatch\Threatwatch::VERSI : null;

  $login = $app['router']->getRoutes()->getByName('login');
  $alamat = ['/'];
  if ($login && in_array('GET', $login->methods(), true) && ! str_contains($login->uri(), '{') && ! $login->getDomain()) {
    $alamat[] = '/' . ltrim($login->uri(), '/');
  }
  foreach ($alamat as $a) {
    $jawab = $kernel->handle($minta($a));
    $hasil['halaman'][$a] = $jawab->getStatusCode();
    if ($jawab->getStatusCode() >= 500 && isset($jawab->exception)) {
      $hasil['galat'] = $jawab->exception->getMessage();
    }
  }
} catch (Throwable $e) {
  $hasil['galat'] = $e->getMessage() . ' (' . basename($e->getFile()) . ':' . $e->getLine() . ')';
}
