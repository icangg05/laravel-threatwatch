<?php

/*
 * Penjaga pintu selama dan sesudah pembaruan paket. Dipanggil storage/framework/maintenance.php, yang dimuat index.php Laravel
 * SEBELUM vendor, jadi tetap bekerja walaupun vendor-nya hilang atau rusak. Karena itu isinya PHP murni.
 *
 * Isi folder pembaruan:
 *   tukar.json              ada = vendor sedang ditukar, situs ditutup sebentar
 *   kunci                   dipegang (flock) selama prosesnya hidup; bila lepas padahal tukar.json masih ada, prosesnya mati
 *   cadangan/               vendor, composer.lock, dan cache sebelum pembaruan; info.json: letak aslinya dan kunci link darurat,
 *                           yang dimatikan dasbor begitu terbuka dengan paket yang baru (Pembaru::matikanDarurat)
 *   kosongkan               ada = OPcache perlu dikosongkan oleh permintaan web berikutnya
 */

namespace Threatwatch\Pembaruan;

const PARAMETER = 'threatwatch-kembalikan';

function baca(string $berkas): ?array
{
  $isi = is_file($berkas) ? json_decode((string) @file_get_contents($berkas), true) : null;

  return is_array($isi) ? $isi : null;
}

/** Ditulis ke berkas lain dulu, supaya yang membaca tidak pernah melihat isi setengah jadi. */
function tulis(string $berkas, string|array $isi): void
{
  $isi = is_array($isi) ? json_encode($isi, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) : $isi;
  $sementara = $berkas . '.' . bin2hex(random_bytes(4));
  if (@file_put_contents($sementara, $isi) !== strlen($isi) || ! @chmod($sementara, 0600) || ! @rename($sementara, $berkas)) {
    @unlink($sementara);

    throw new \RuntimeException("$berkas tidak bisa ditulis. Periksa izin folder dan sisa ruang disknya.");
  }
}

/** Ubah sebagian keadaan yang ditampilkan di dasbor. */
function catat(string $folder, array $ubah): void
{
  tulis("$folder/keadaan.json", $ubah + (baca("$folder/keadaan.json") ?? []));
}

/** Tautan simbolik hanya dilepas; isi yang ditujunya tidak disentuh. */
function hapusFolder(string $folder): void
{
  if (is_link($folder) || is_file($folder)) {
    @unlink($folder);

    return;
  }
  foreach (@scandir($folder) ?: [] as $nama) {
    $nama === '.' || $nama === '..' || hapusFolder("$folder/$nama");
  }
  @rmdir($folder);
}

/** Salin sebuah berkas beserta izin dan waktunya. */
function salinBerkas(string $dari, string $ke): bool
{
  return @copy($dari, $ke) && filesize($ke) === filesize($dari) && chmod($ke, fileperms($dari) & 0777) && touch($ke, filemtime($dari));
}

/** Sidik jari daftar paket di sebuah vendor. */
function sidik(string $vendor): string
{
  return (string) @sha1_file("$vendor/composer/installed.json");
}

/** Pasang pemanggil berkas ini di jalur yang selalu dimuat index.php Laravel. */
function pasangPintu(string $folder, string $pintu): void
{
  $berkas = var_export("$folder/penyelamat.php", true);
  tulis($pintu, "<?php\n\n// Threatwatch: menjaga pembaruan paket dan melayani link daruratnya. Hilang sendiri setelah linknya tidak berlaku.\nif (is_file(\$penyelamat = $berkas)) {\n  require_once \$penyelamat;\n  \\Threatwatch\\Pembaruan\\jaga(" . var_export($folder, true) . ");\n}\n");
  @chmod($pintu, 0644);
}

/** Lepas pintunya, kecuali sudah diganti `php artisan down`. */
function lepasPintu(string $pintu): void
{
  str_contains((string) @file_get_contents($pintu), 'Threatwatch\Pembaruan') && @unlink($pintu);
}

/** Cadangan yang masih lengkap, atau null. */
function cadangan(string $folder): ?array
{
  return is_dir("$folder/cadangan/vendor") ? baca("$folder/cadangan/info.json") : null;
}

/** Keterangannya dihapus lebih dulu: cadangan yang baru terhapus sebagian tidak boleh dianggap lengkap. */
function hapusCadangan(string $folder): void
{
  @unlink("$folder/cadangan/info.json");
  hapusFolder("$folder/cadangan");
}

/** PHP di web masih bisa memakai kode lama dari OPcache selama beberapa detik (opcache.revalidate_freq). */
function kosongkanOpcache(): void
{
  if (function_exists('opcache_reset')) {
    @opcache_reset();
    sleep(2);
  }
}

/**
 * Kembalikan vendor, composer.lock, dan cache seperti sebelum pembaruan. Aman diulang bila terputus di tengah: situsnya baru
 * dibuka, dan cadangannya baru dihapus, setelah semuanya kembali. Pemanggilnya sudah memegang kunci dan menutup situsnya.
 *
 * @param  callable|null  $segarkan  mengosongkan OPcache di web; null = proses ini sendiri di web
 */
function kembalikan(string $folder, ?callable $segarkan = null): void
{
  $cadangan = "$folder/cadangan";
  $info = baca("$cadangan/info.json");
  if (! $info) {
    @unlink("$folder/tukar.json"); // belum sempat mencadangkan, jadi belum ada yang berubah

    return;
  }

  $tempat = $info['tempat'];
  foreach ($tempat['cache'] as $nama => $berkas) {
    @unlink($berkas);
    is_file("$cadangan/cache/$nama.php") && salinBerkas("$cadangan/cache/$nama.php", $berkas);
  }
  is_file("$cadangan/composer.lock") && tulis($tempat['lock'], (string) file_get_contents("$cadangan/composer.lock"));
  @chmod($tempat['lock'], $info['izin_lock'] ?? 0644);
  kosongkanTampilan($tempat['tampilan']);

  $buang = null;
  if (is_dir("$cadangan/vendor")) {
    if (is_dir($tempat['vendor']) && ! @rename($tempat['vendor'], $buang = "$folder/buang-" . bin2hex(random_bytes(3)))) {
      throw new \RuntimeException("$tempat[vendor] tidak bisa dipindahkan. Periksa izin foldernya.");
    }
    if (! @rename("$cadangan/vendor", $tempat['vendor'])) {
      throw new \RuntimeException("$cadangan/vendor tidak bisa dipindahkan ke $tempat[vendor]. Pindahkan lewat File Manager.");
    }
  }

  tulis("$folder/terima.json", $info['folder']);
  $segarkan ? $segarkan() : kosongkanOpcache();
  @unlink("$folder/tukar.json");
  hapusCadangan($folder);
  lepasPintu($tempat['pintu']);
  $buang && hapusFolder($buang);
}

/** Tampilan Blade yang sudah disusun dibuat ulang oleh versi yang terpasang. */
function kosongkanTampilan(string $folder): void
{
  foreach (glob("$folder/*.php") ?: [] as $berkas) {
    @unlink($berkas);
  }
}

/** Dipanggil di awal setiap permintaan web, sebelum Laravel dimuat. */
function jaga(string $folder): void
{
  if (PHP_SAPI === 'cli') {
    return;
  }
  if (is_file("$folder/kosongkan")) {
    @unlink("$folder/kosongkan");
    function_exists('opcache_reset') && @opcache_reset();
  }

  if ($tukar = baca("$folder/tukar.json")) {
    $kunci = (string) ($_SERVER['HTTP_X_THREATWATCH_PEMBARUAN'] ?? '');
    if ($kunci !== '' && hash_equals($tukar['kunci'], $kunci)) {
      if (isset($_SERVER['HTTP_X_THREATWATCH_PING'])) {
        jawab(200, 'siap', 'siap');
      }

      return; // prosesnya sendiri, sedang menguji vendor yang baru
    }
    pulihkanBilaMati($folder) || jawab(503, 'tutup', halaman('Situs sedang diperbarui', 'Halaman ini terbuka sendiri beberapa detik lagi.', segarkan: true));

    return;
  }

  $info = cadangan($folder);
  if (! $info || time() > $info['darurat_sampai']) {
    lepasPintu(__DIR__ . '/../../maintenance.php');

    return;
  }
  $token = $_GET[PARAMETER] ?? null;
  if (is_string($token) && $token !== '' && hash_equals($info['darurat'], $token)) {
    darurat($folder, $info);
  }
}

/** Prosesnya mati saat vendor sedang ditukar: permintaan pertama yang mendapat kuncinya mengembalikan semuanya. */
function pulihkanBilaMati(string $folder): bool
{
  $kunci = @fopen("$folder/kunci", 'c');
  if (! $kunci || ! flock($kunci, LOCK_EX | LOCK_NB)) {
    return false;
  }

  try {
    clearstatcache();
    if (is_file("$folder/tukar.json")) { // bila sudah hilang, prosesnya baru saja selesai dengan baik
      ignore_user_abort(true);
      @set_time_limit(120);
      kembalikan($folder);
      catat($folder, ['selesai' => 'kembali', 'galat' => 'Prosesnya terputus saat paketnya ditukar.', 'waktu' => time()]);
    }

    return true;
  } catch (\Throwable) {
    return false;
  } finally {
    flock($kunci, LOCK_UN);
  }
}

/** Link darurat. Membukanya belum mengubah apa pun, dan tombolnya masih meminta konfirmasi. */
function darurat(string $folder, array $info): never
{
  if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST' || ($_POST['yakin'] ?? null) !== '1') {
    $ubah = $info['ubah'];
    $apa = count($ubah) === 1 && $ubah[0]['dari'] ? "{$ubah[0]['nama']} kembali dari {$ubah[0]['ke']} ke {$ubah[0]['dari']}" : count($ubah) . ' paket kembali ke versi sebelumnya';
    jawab(200, 'darurat', halaman('Kembalikan paket ke versi sebelumnya?', 'Dipakai hanya bila situsnya galat setelah pembaruan ' . (new \DateTime('@' . $info['waktu']))->setTimezone(new \DateTimeZone($info['zona']))->format('d/m/Y H.i') . '.',
      yakin: "$apa, termasuk celah yang sudah ditutup. Situsnya tertutup beberapa detik."));
  }

  $kunci = @fopen("$folder/kunci", 'c');
  if (! $kunci || ! flock($kunci, LOCK_EX | LOCK_NB)) {
    jawab(409, 'darurat', halaman('Pembaruan masih berjalan', 'Tunggu sebentar, lalu buka lagi link ini.'));
  }
  if (sidik($info['tempat']['vendor']) !== $info['sidik']) {
    jawab(409, 'darurat', halaman('Tidak dikembalikan', 'Folder vendor sudah diganti sejak pembaruan itu, jadi cadangannya tidak cocok lagi.'));
  }

  try {
    ignore_user_abort(true);
    @set_time_limit(120);
    tulis("$folder/tukar.json", ['kunci' => bin2hex(random_bytes(20)), 'mulai' => time()]);
    sleep(1); // permintaan yang sedang berjalan diselesaikan dulu
    kembalikan($folder);
    // Hasil di dasbor bisa saja sudah ditutup, jadi semua yang ditampilkannya ditulis lagi.
    catat($folder, ['id' => $info['id'], 'kerja' => 'kembalikan', 'jenis' => $info['jenis'], 'ubah' => $info['ubah'], 'selesai' => 'kembali', 'galat' => null, 'rinci' => '', 'waktu' => time(), 'oleh' => 'link darurat']);
  } catch (\Throwable $e) {
    jawab(500, 'darurat', halaman('Belum berhasil', $e->getMessage()));
  } finally {
    flock($kunci, LOCK_UN);
  }
  jawab(200, 'darurat', halaman('Sudah dikembalikan', 'Situs memakai lagi paket yang lama. Silakan buka halaman depannya.'));
}

function jawab(int $status, string $tanda, string $isi): never
{
  http_response_code($status);
  header('Content-Type: text/html; charset=utf-8');
  header('Cache-Control: no-store, private');
  header('X-Robots-Tag: noindex');
  header("X-Threatwatch-Pembaruan: $tanda");
  $status === 503 && header('Retry-After: 10');
  echo $isi;
  exit;
}

/** @param  string|null  $yakin  ada = halamannya berisi tombol Kembalikan, dan ini penjelasan di konfirmasinya (popover, tanpa JavaScript) */
function halaman(string $judul, string $pesan, bool $segarkan = false, ?string $yakin = null): string
{
  $e = fn (string $teks) => htmlspecialchars($teks, ENT_QUOTES);
  $huruf = (string) @file_get_contents(__DIR__ . '/roboto.woff2'); // ditanam: Laravel belum tentu bisa mengirimnya

  return '<!DOCTYPE html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">'
    . ($segarkan ? '<meta http-equiv="refresh" content="5">' : '') . "<title>{$e($judul)}</title>"
    . ($huruf === '' ? '' : '<style>@font-face{font-family:"TW Roboto";font-weight:400 700;src:url(data:font/woff2;base64,' . base64_encode($huruf) . ') format("woff2")}</style>')
    . '<style>*{box-sizing:border-box;margin:0}body{min-height:100vh;min-height:100dvh;display:grid;place-content:center;justify-items:center;gap:12px;padding:24px;text-align:center;color:#fff;background:radial-gradient(90% 60% at 50% 0,#24568c,transparent 70%),#11263e;font:16px/1.55 "TW Roboto",Roboto,system-ui,sans-serif}h1{font-size:clamp(21px,5vw,29px);line-height:1.2;text-wrap:balance}p{max-width:34rem;color:#c9d7e8;text-wrap:pretty;overflow-wrap:anywhere}button{margin-top:6px;min-height:44px;padding:0 20px;border:0;border-radius:5px;background:#d5342c;color:#fff;font-family:inherit;font-size:15px;font-weight:600;cursor:pointer}button:focus-visible{outline:2px solid #fff;outline-offset:3px}[popover]{width:min(400px,calc(100vw - 32px));margin:auto;padding:20px;border:0;border-radius:8px;text-align:left;color:#151b26;background:#fff;box-shadow:0 18px 50px rgb(0 0 0/.35)}[popover]::backdrop{background:rgb(8 18 32/.6)}[popover] h2{font-size:18px;line-height:1.3;margin-bottom:6px}[popover] p{color:#5a6475;font-size:15px}[popover] form{display:flex;flex-wrap:wrap;justify-content:flex-end;gap:8px;margin-top:12px}[popover] button:focus-visible{outline-color:#1d5fae}button.batal{background:#fff;color:#151b26;box-shadow:inset 0 0 0 1px #d5d9e1}i{width:30px;height:30px;border:3px solid rgb(255 255 255/.25);border-top-color:#fff;border-radius:50%;animation:p .9s linear infinite}@keyframes p{to{rotate:1turn}}@media(prefers-reduced-motion:reduce){i{animation-duration:4s}}</style></head><body>'
    . ($segarkan ? '<i aria-hidden="true"></i>' : '') . "<h1>{$e($judul)}</h1><p>{$e($pesan)}</p>"
    . ($yakin === null ? '' : '<button type="button" popovertarget="yakin">Kembalikan</button><div id="yakin" popover role="alertdialog" aria-labelledby="yakin-judul" aria-describedby="yakin-isi"><h2 id="yakin-judul">Yakin dikembalikan sekarang?</h2>'
      . "<p id=\"yakin-isi\">{$e($yakin)}</p>" . '<form method="post"><input type="hidden" name="yakin" value="1"><button type="button" class="batal" popovertarget="yakin" popovertargetaction="hide" autofocus>Batal</button><button>Ya, kembalikan</button></form></div>')
    . '</body></html>';
}
