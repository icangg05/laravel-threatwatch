# laravel-threatwatch

Pantauan serangan dan pemblokiran IP untuk Laravel 12 dan 13 (PHP 8.2 ke atas). Sekali pasang, langsung bekerja di semua halaman.

- **Lalu lintas langsung**: siapa membuka apa, dari negara mana, dan mana yang menyerang.
- **Catatan login**: berhasil dan gagal, tanpa pernah menyimpan sandinya.
- **Deteksi serangan**: SQL injection, XSS, pencarian `.env`, `.git`, webshell, berkas cadangan, dan alat pemindai.
- **Blokir IP** otomatis atau manual, untuk seluruh situs. Halaman cache yang dikirim Apache tanpa PHP ikut tertutup.
- Dasbor sendiri di `/threatwatch`, dengan akun dan halaman masuk yang terpisah dari aplikasi. Tidak perlu Livewire, Filament, Vite, Redis, atau cron.

## Memasang

```bash
composer config repositories.threatwatch vcs https://github.com/icangg05/laravel-threatwatch
composer require icangg05/laravel-threatwatch
php artisan threatwatch:install
```

Perintah terakhir membuat tabel, `config/threatwatch.php`, blok di `public/.htaccess`, dan akun dasbor. Username dan sandinya ditampilkan **sekali saja**:

```
  Username    : threatwatch
  Kata sandi  : (20 huruf dan angka acak)
  Simpan sekarang. Sandi ini tidak bisa ditampilkan lagi.
```

Buka `/threatwatch`, masuk dengan akun itu, lalu ganti sandinya di **Pengaturan**. Pemeriksaannya sudah aktif di semua halaman sejak perintah tadi selesai.

Perintah ini aman diulang: yang sudah ada tidak diubah.

### Di server

1. Unggah kodenya seperti biasa, termasuk `composer.lock` dan `config/threatwatch.php`, lalu jalankan `composer install --no-dev`. Jangan mengunggah folder `storage/framework/threatwatch`: isinya daftar blokir dan pengaturan milik server itu sendiri.
2. `php artisan optimize:clear`.
3. `php artisan threatwatch:install --force`. Catat sandi yang muncul; akun di server berbeda dengan akun di komputer Anda.
4. `php artisan optimize`.

Langkah 3 juga menambahkan blok ke `public/.htaccess` di server bila belum ada. Bila hosting memakai `.htaccess` di folder lain, tempel sendiri blok `# BEGIN Threatwatch … # END Threatwatch` di **baris paling atas** berkas itu. Jangan menimpa seluruh isinya.

### Periksa sebelum mengaktifkan

| Bila proyeknya… | Lakukan |
|---|---|
| login dengan `Auth::validate()` atau memeriksa sandi sendiri | kirim event `Failed` saat sandinya salah (contoh di bawah) |
| mengosongkan cache setiap kali database berubah | kecualikan tabel berawalan `threatwatch_`, karena setiap kunjungan dicatat |
| punya cadangan database otomatis | lewati isi tabel `threatwatch_kunjungan` |
| punya tes otomatis | tambahkan `<env name="THREATWATCH_AKTIF" value="false"/>` di `phpunit.xml` |

`Auth::attempt()`, Breeze, Fortify, dan Filament sudah mengirim event-nya sendiri. Untuk yang lain:

```php
event(new \Illuminate\Auth\Events\Failed('web', $pengguna /* atau null */, ['email' => $email]));
```

## Dua mode

| | Pantau (awal) | Lindungi |
|---|---|---|
| Pola serangan | dicatat | ditolak (403) |
| 3 serangan dalam 1 jam | diusulkan untuk diblokir | diblokir 2 hari |
| 60 halaman 404 dalam 1 menit | diusulkan untuk diblokir | diblokir 2 hari |
| Lebih dari 240 permintaan per menit | dicatat | ditahan sampai menit berikutnya (429) |
| Salah sandi 10 kali dalam 1 jam, di aplikasi atau di dasbor | diblokir 1 hari | diblokir 1 hari |
| Login dengan nama terlarang (`admin`, `root`, …) yang tidak ada akunnya | diblokir 2 hari | diblokir 2 hari |

Mulailah dengan Pantau selama sekitar seminggu. Buka **Lalu lintas → Serangan** dan pastikan tidak ada pengunjung biasa di sana, lalu pindah ke Lindungi lewat **Pengaturan**. Semua angka di atas bisa diubah di halaman yang sama.

Yang tidak pernah diblokir: daftar putih, jaringan Cloudflare, server itu sendiri, IP lokal, dan (untuk blokir otomatis) perayap asli Google, Bing, Apple, Yandex, dan DuckDuckGo. Perayap palsu yang hanya mengaku Googlebot tetap diblokir.

## Lupa sandi dasbor

`php artisan threatwatch:password` membuat sandi baru dan mengeluarkan semua yang masih masuk.

## Darurat: Anda sendiri terblokir

Buka File Manager di cPanel, masuk ke `storage/framework/threatwatch/blokir`, lalu hapus berkas bernama IP Anda. Akses langsung terbuka. Untuk IPv6, hapus juga berkas yang namanya empat kelompok pertama IP itu.

Lewat terminal: `php artisan threatwatch:unblock 203.0.113.7`. Untuk mematikan semuanya, isi `THREATWATCH_AKTIF=false` di `.env` dan jalankan `php artisan optimize`; blok `.htaccess` tetap menolak IP yang berkasnya masih ada.

## Perintah

```bash
php artisan threatwatch:status
php artisan threatwatch:block 203.0.113.7 --jam=48 --alasan="Cari webshell"   # tanpa --jam: permanen
php artisan threatwatch:unblock 203.0.113.7
php artisan threatwatch:password
```

## Mengatur

Semua pilihan dijelaskan di `config/threatwatch.php`. Yang paling sering dipakai:

- `tampilan`: nama, logo, warna, dan tautan Kembali di dasbor.
- `tampilan.tema`: bawaannya `ikut`, yaitu mengikuti mode terang atau gelap yang sedang dipakai di aplikasi, dan terang bila aplikasi tidak punya pilihan tema. Isi `terang` atau `gelap` untuk memaksanya. Bila aplikasi menyimpan temanya dengan nama lain, tambahkan ke `kunci_tema`.
- `kecualikan`: alamat yang polanya tidak diperiksa.
- `jangan_catat` dan `jangan_catat_agen`: alamat atau User-Agent yang ramai tetapi tidak penting, misalnya pemantau uptime. Bila mencurigakan, tetap dicatat.
- `matikan_aturan`: mematikan satu jenis deteksi yang sering keliru di proyek itu.
- `simpan_hari` dan `simpan_baris`: catatan disimpan 14 hari, paling banyak 20.000 baris.

Angka untuk menu admin proyek Anda (blokir otomatis 24 jam terakhir dan usulan yang belum diputuskan): `Threatwatch\Threatwatch::jumlahBaru()`.

## Memperbarui

```bash
composer update icangg05/laravel-threatwatch
php artisan migrate
```

Bila blok `.htaccess` berubah di versi baru, ganti bloknya dengan isi `vendor/icangg05/laravel-threatwatch/stubs/htaccess.txt`.

## Yang perlu diketahui

- **Halaman cache yang dikirim langsung oleh Apache atau Cloudflare tidak tercatat** di Lalu lintas, karena tidak lewat Laravel. Halaman yang dikirim Cloudflare juga tetap terbuka bagi IP yang diblokir.
- **Satu IP bisa dipakai banyak orang**: kantor, wifi umum, dan operator seluler. Pilih lama blokir yang wajar, dan masukkan IP tetap kantor ke daftar putih. Batas permintaan per menit juga dihitung per IP.
- IPv6 dihitung dan diblokir satu jaringan (/64), karena alamat setiap perangkat berganti-ganti. Bila kelompok ketiga dan keempatnya nol, blok `.htaccess` hanya mengenali alamat yang persis sama; halaman yang lewat Laravel tetap tertutup untuk seluruh jaringannya.
- Kiriman form dari pengguna yang sudah login tidak diperiksa, karena editor di panel admin memang mengirim HTML.
- Ini lapisan tambahan. Validasi, kueri berparameter, dan pembaruan Laravel tetap wajib. Banjir permintaan besar (DDoS) adalah urusan Cloudflare.

## Mengembangkan

```bash
composer install
vendor/bin/phpunit
```

Pola deteksi ada di `src/Detektor.php`. Setiap pola baru wajib disertai contoh di `tests/DetektorTest.php`: yang harus kena dan yang tidak boleh kena.
