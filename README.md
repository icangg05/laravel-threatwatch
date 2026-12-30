<img src="resources/logo.svg" alt="" width="72">

# laravel-threatwatch

Pantauan serangan dan pemblokiran IP untuk Laravel 12 dan 13 (PHP 8.2 ke atas). Sekali pasang, langsung bekerja di semua halaman.

- **Log Keamanan langsung**: serangan, login, dan alamat yang tidak ada (404), lengkap dengan IP, negara, dan halaman asal formnya. Kunjungan biasa tidak dicatat, begitu juga berkas yang dicari sendiri oleh peramban dan mesin pencari (`/favicon.ico`, `/ads.txt`, `/.well-known/…`).
- **Data diperbarui otomatis**: isi Beranda, daftar di Log Keamanan dan Blokir, serta angka dan grafik di menu samping diperbarui setiap 5 detik tanpa memuat ulang halaman, dan dijeda selama tabnya tidak terlihat. Bisa dimatikan di Pengaturan, kecuali Log Keamanan yang punya tombol **Jeda** sendiri. Yang sedang dicentang atau dibuka tetap di tempatnya, dan Log Keamanan berhenti menyegar selama ada yang dicentang. Tombol di Pemeriksaan juga bekerja tanpa memuat ulang halaman.
- **Asal serangan**: IP yang paling sering menyerang dan urutan negaranya selama 7 hari terakhir. Negara sebuah IP dibaca dari Cloudflare.
- **Catatan login**: berhasil dan gagal, tanpa pernah menyimpan sandinya.
- **Penahan login**: 3 kali salah sandi menunggu 60 detik. Ditambahkan sendiri bila aplikasinya belum punya.
- **Deteksi serangan**: SQL injection, XSS, pencarian `.env`, `.git`, webshell, berkas cadangan, celah aplikasi lain (WordPress, Joomla, Tomcat, dan sejenisnya), dan alat pemindai.
- **Notifikasi Telegram** saat IP diblokir, ada usulan blokir, login mencurigakan, atau berkas berbahaya, ditambah ringkasan harian.
- **Blokir IP** otomatis atau manual, untuk seluruh situs. Halaman cache yang dikirim Apache tanpa PHP ikut tertutup. Beberapa IP bisa dicentang lalu dilepas, dipermanenkan, diblokir, atau diabaikan sekaligus. Di Log Keamanan, IP dari catatan yang dicentang juga bisa diblokir sekaligus. **Pilih semua N IP** mengenai semua yang cocok dengan saringannya, juga di halaman lain, paling banyak 500 sekali jalan.
- **Pemeriksaan berkas**: webshell, skrip asing, `.htaccess` yang disusupi, sisipan judi online, dan kode yang berubah tanpa sepengetahuan Anda.
- **Kunci folder unggahan**: skrip yang lolos terunggah ke `storage` atau `uploads` tidak bisa dijalankan.
- **Cek kesehatan**: paket PHP yang celahnya sudah diumumkan, `.env` atau `.git` yang bisa dibuka dari luar, `APP_DEBUG` yang masih menyala, dan versi PHP yang sudah tidak didukung.
- **Pemilik IP**: ikon di sebelah IP di Log Keamanan dan Blokir menanyakan perusahaan pemilik jaringannya ke rdap.org, misalnya operator seluler atau penyedia server.
- Dasbor sendiri di `/threatwatch`, dengan akun terpisah dari aplikasi dan link login rahasia yang tidak bisa ditebak. Tidak perlu Livewire, Filament, Vite, Redis, atau cron.

## Memasang

```bash
composer config repositories.threatwatch vcs https://github.com/icangg05/laravel-threatwatch
composer require icangg05/laravel-threatwatch
php artisan threatwatch:install
```

Perintah terakhir membuat tabel, `config/threatwatch.php`, blok di `.htaccess`, dan akun dasbor. Username, sandi, dan link loginnya ditampilkan di akhir:

```
  Username    : threatwatch
  Kata sandi  : (20 huruf dan angka acak)
  Link login  : https://situs-anda.id/threatwatch/(24 huruf dan angka acak)
  Simpan ketiganya sekarang. Kata sandinya tidak bisa ditampilkan lagi.
```

Buka link itu, lalu masuk. Sandi acaknya sudah aman; bila ingin sandi sendiri, ganti di **Pengaturan**. Pemeriksaannya sudah aktif di semua halaman sejak perintah tadi selesai.

Perintah ini aman diulang: yang sudah ada tidak diubah, kecuali blok `.htaccess` yang lama atau alamatnya keliru.

### Di server

1. Unggah kodenya seperti biasa, termasuk `composer.lock` dan `config/threatwatch.php`, lalu jalankan `composer install --no-dev`. Jangan mengunggah folder `storage/framework/threatwatch`: isinya daftar blokir dan pengaturan milik server itu sendiri.
2. `php artisan optimize:clear`.
3. `php artisan threatwatch:install --force`. Catat sandi dan link login yang muncul; keduanya berbeda dengan yang di komputer Anda. Pastikan `APP_URL` di `.env` server sudah benar, karena dipakai untuk menulis linknya.
4. `php artisan optimize`.

Langkah 3 juga memasang blok `.htaccess`. Folder website dicari sendiri, jadi tidak perlu disebutkan walaupun domainnya tidak menunjuk ke folder `public` proyek:

| Susunan di server | Bloknya dipasang di |
|---|---|
| Domain ke folder `public` proyek | `public/.htaccess` |
| Domain ke folder lain, mis. `public_html`, dan proyeknya di luar folder itu | `public_html/.htaccess`, dengan alamat lengkap ke folder `storage` proyek |
| Seluruh proyek di dalam folder domain | `.htaccess` di folder domain dan di `public` |

Caranya: perintah itu membuka situs Anda sendiri (`APP_URL`) dan menanyakan letaknya ke server web. Setelah memasang, perintah itu memblokir IP server ini sekejap untuk memastikan Apache memang menolaknya; hasilnya ditulis sebagai "Sudah diuji". Bila situsnya menjadi galat, `.htaccess` yang lama langsung dikembalikan. Isi lainnya tidak disentuh, dan setiap versi lama disimpan di `storage/framework/threatwatch/htaccess-lama-…`.

Bila situsnya tidak bisa dibuka dari terminal, buka dasbor. **Beranda → Halaman cache** memperingatkan bila bloknya belum ada atau alamatnya keliru, dengan tombol untuk memasangnya.

### Periksa sebelum mengaktifkan

| Bila proyeknya… | Lakukan |
|---|---|
| login dengan `Auth::validate()` atau memeriksa sandi sendiri | kirim event `Failed` saat sandinya salah (contoh di bawah) |
| mengosongkan cache setiap kali database berubah | kecualikan tabel berawalan `threatwatch_`, karena setiap kejadian dicatat di sana |
| punya cadangan database otomatis | lewati isi tabel `threatwatch_kunjungan` |
| punya tes otomatis | tambahkan `<env name="THREATWATCH_AKTIF" value="false"/>` di `phpunit.xml` |

`Auth::attempt()`, Breeze, Fortify, dan Filament sudah mengirim event-nya sendiri. Untuk yang lain:

```php
event(new \Illuminate\Auth\Events\Failed('web', $pengguna /* atau null */, ['email' => $email]));
```

## Link login

Halaman login hanya terbuka di `/threatwatch/{token}`. Tanpa token yang benar, `/threatwatch` dan semua alamat di bawahnya menjawab 404, sama seperti halaman yang memang tidak ada. Setelah masuk, dasbornya dibuka di alamat biasa. Semua jawabannya menyertakan `X-Robots-Tag: noindex, nofollow`, jadi tidak masuk hasil pencarian.

- Simpan linknya di bookmark. Bila sesi Anda habis, buka lagi lewat link itu.
- **Ingat saya** di halaman login membuat perangkat itu tetap masuk selama 30 hari. Lamanya bisa diubah menjadi 1, 7, 30, atau 90 hari di **Pengaturan → Dasbor**. Jangan dicentang di komputer bersama.
- Hanya akun Threatwatch yang bisa masuk. Admin aplikasi mendapat 404, walaupun sedang login di peramban yang sama.
- Tombol **Keluar** hanya melupakan perangkat yang sedang dipakai. Mengganti sandi melupakan semua perangkat lain.
- **Pengaturan → Perangkat → Keluarkan semua perangkat** mengeluarkan semua ponsel dan komputer lain tanpa mengganti sandi, termasuk yang memakai Ingat saya. Perangkat yang sedang dipakai tetap masuk.
- Keluar dari aplikasi tidak ikut mengeluarkan Anda dari dasbor. Di komputer bersama, pakai juga tombol **Keluar** di dasbor.
- Mengganti link: **Pengaturan → Link login → Buat link baru**, atau `php artisan threatwatch:link --baru`. Link lama langsung tidak berlaku.
- Lupa link: `php artisan threatwatch:link`.
- Menautkannya dari menu admin aplikasi: `Threatwatch\Threatwatch::tautanMasuk()`. Tampilkan hanya kepada admin yang mengurus keamanan.

Tokennya disamarkan menjadi `***` di Log Keamanan.

## Penahan login

Tiga kali salah sandi (dalam 10 menit) menahan percobaan berikutnya selama 60 detik, dihitung per nama dan per jaringan IP. Pesannya, "Terlalu banyak percobaan. Coba lagi dalam 60 detik.", muncul di isian email atau username form login itu, termasuk di komponen Livewire.

Sebelum menahan, Threatwatch memeriksa dulu apakah aplikasinya **sudah menahan sendiri**: Breeze, Fortify, Filament, `throttle` di rute login, atau `RateLimiter` di kode loginnya. Bila sudah, tidak ada yang ditambahkan. Hasil pemeriksaannya ditulis saat `php artisan threatwatch:install`:

```
INFO  app/Http/Controllers/LoginController.php belum menahan salah sandi. Sekarang 3 kali salah sandi menahan login 60 detik.
```

`tahan_login` di `config/threatwatch.php` mengaturnya: `'otomatis'` (awal), `true` (selalu), atau `false` (tidak pernah). Ini berlaku untuk login yang memakai `Auth::attempt()`. Login yang memakai `Auth::validate()` atau memeriksa sandi sendiri tidak bisa ditahan dari luar, kecuali aplikasinya mengumumkan percobaannya sebelum memeriksa sandi:

```php
event(new \Illuminate\Auth\Events\Attempting('web', ['email' => $email, 'password' => $sandi], false));
```

Login ke dasbor Threatwatch selalu ditahan dengan aturan yang sama.

### Akun yang ditebak dari banyak IP

Batas per IP tidak menahan penebak yang terus berganti IP, karena setiap IP baru mendapat jatah baru. Karena itu kegagalan satu nama dari semua IP juga dihitung. Setelah 10 kali gagal dari minimal 5 jaringan berbeda dalam 1 jam, percobaan ke nama itu ditolak sebelum sandinya diperiksa, kecuali dari:

- perangkat yang pernah berhasil login ke akun itu dalam 180 hari terakhir, dikenali dari cookie;
- jaringan yang pernah berhasil login, selama catatannya masih ada di Log Keamanan;
- IP di daftar putih.

Pemilik akun yang memakai perangkat baru saat itu bisa masuk dulu ke dasbor Threatwatch. Setelah itu jaringannya dikenal, dan login aplikasinya terbuka. Login dasbor sendiri tidak ikut aturan ini.

- Pembatasannya lepas sendiri setelah kegagalan dalam 1 jam terakhir kembali di bawah batas. Penebaknya jadi hanya mendapat sekitar 10 percobaan per jam, dari berapa pun IP yang dipakai.
- Nama yang tidak ada akunnya diperlakukan sama, dan jawabannya sama, jadi penebak tidak tahu nama mana yang benar.
- Percobaan yang ditolak tidak dihitung sebagai gagal login. IP dari luar negeri dan nama terlarang tetap diblokir menurut aturannya masing-masing.
- Bila akunnya memang ada, Telegram mengabarkannya sekali per 6 jam.
- Berjalan otomatis, tanpa isian di dasbor. Angkanya `jaga_akun` di `config/threatwatch.php`; 0 mematikannya.

Aturan ini memakai event login Laravel, jadi berlaku untuk `Auth::attempt()`, Fortify, Breeze, dan Filament. Untuk `Auth::validate()`, lihat contoh di atas.

## Dua mode

| | Pantau (awal) | Lindungi |
|---|---|---|
| Pola serangan | dicatat | ditolak (403) |
| 3 serangan dalam 1 jam | diusulkan untuk diblokir | diblokir 2 hari, lalu bertingkat |
| Membuka [link terlarang](#link-terlarang), bila daftarnya diisi | langsung diusulkan untuk diblokir | langsung diblokir 1 hari, lalu bertingkat |
| Satu serangan dari [luar negeri](#luar-negeri), bila aturannya dinyalakan | langsung diusulkan untuk diblokir | langsung diblokir 1 hari, lalu bertingkat |
| Alamat serangan yang sama diminta [dari minimal 5 jaringan](#serangan-yang-berganti-ip) dalam 1 jam | jaringan kelima dan seterusnya langsung diusulkan untuk diblokir | jaringan kelima dan seterusnya langsung diblokir 2 hari, lalu bertingkat |
| 30 alamat berbeda yang tidak ada (404) dalam 1 menit | diusulkan untuk diblokir | diblokir 2 hari, lalu bertingkat |
| Lebih dari 240 permintaan per menit | dicatat | ditahan sampai menit berikutnya (429) |
| Salah sandi 6 kali dalam 1 jam, di aplikasi atau di dasbor | diblokir 1 jam, lalu bertingkat | diblokir 1 jam, lalu bertingkat |
| Satu kali gagal login dari [luar negeri](#luar-negeri), bila aturannya dinyalakan | langsung diblokir 1 hari, lalu bertingkat | langsung diblokir 1 hari, lalu bertingkat |
| Satu akun gagal login 10 kali [dari minimal 5 jaringan](#akun-yang-ditebak-dari-banyak-ip) dalam 1 jam | hanya perangkat dan jaringan yang dikenal yang bisa login | hanya perangkat dan jaringan yang dikenal yang bisa login |
| Login dengan nama terlarang (`admin`, `root`, …) yang tidak ada akunnya, di aplikasi atau di dasbor | langsung diblokir 1 jam, lalu bertingkat | langsung diblokir 1 jam, lalu bertingkat |

Setiap serangan dihitung, juga yang sama dan berulang. Yang dihitung sekali hanya gambar, CSS, skrip, dan `/config.json` di alamat yang sama, karena peramban memintanya sendiri setiap kali halamannya dibuka.

Di mode Lindungi serangan dinilai sebelum dijawab, jadi permintaan sesudah serangan ketiga langsung ditolak. Di Log Keamanan, serangan ketiga itu bertanda ikon blokir, dan permintaan sesudahnya tercatat sebagai Diblokir, paling banyak sebaris per menit. Yang dikirim pemindai tepat bersamaan masih bisa tercatat lebih dari tiga, karena semuanya sudah masuk sebelum hitungannya sampai.

Gambar, CSS, dan skrip yang hilang tidak masuk hitungan 404, dan satu alamat yang diminta berulang dihitung sekali. Orang yang membuka halaman dengan banyak gambar rusak tidak ikut diblokir.

**Hukuman bertingkat.** IP yang berulah lagi setelah blokirnya habis diblokir lebih lama:

| | Pertama | Kedua | Ketiga dan seterusnya |
|---|---|---|---|
| Serangan dan banyak 404 | 2 hari | 7 hari | 30 hari |
| Link terlarang dan luar negeri | 1 hari | 7 hari | 30 hari |
| Salah sandi dan nama terlarang | 1 jam | 6 jam | 1 hari |

- Blokir pertama selama yang dipilih di **Pengaturan**. Bila pilihan itu lebih panjang dari angka di tabel, pilihan itu yang berlaku. Contohnya, lama blokir login 2 hari membuat semuanya 2 hari.
- Tidak ada yang otomatis permanen, karena IP bisa berpindah ke orang lain. Yang terus kembali terlihat dari alasannya, misalnya "Blokir ke-3: Cari webshell", dan bisa dipermanenkan dari halaman Blokir.
- Yang dihitung hanya blokir yang dijalani sampai habis. Serangan dan login dihitung terpisah; link terlarang, luar negeri, dan blokir manual ikut hitungan serangan.
- Hitungan blokir dimulai lagi dari pertama setelah IP itu dilepas, usulannya diabaikan, atau IP itu tidak diblokir selama 90 hari (untuk login 7 hari).
- Hukuman login lebih ringan karena satu IP bisa dipakai banyak orang.
- Bisa dimatikan di **Pengaturan → Serangan**. Setelah itu setiap blokir selama yang dipilih di Pengaturan.

Di login aplikasi, nama terlarang juga dikenali dalam bentuk email: `admin@gmail.com` dinilai sebagai `admin`. Bila ada akun dengan nama depan itu, misalnya `admin@situs-anda.id`, percobaannya hanya dihitung sebagai salah sandi, karena pemiliknya bisa saja salah menulis domain.

Mulailah dengan Pantau selama sekitar seminggu. Buka **Log Keamanan → Serangan** dan pastikan tidak ada pengunjung biasa di sana, lalu pindah ke Lindungi lewat **Pengaturan**. Semua angka di atas bisa diubah di halaman yang sama.

Yang tidak pernah diblokir: daftar putih, jaringan Cloudflare, server itu sendiri, IP lokal, dan perayap asli Google, Bing, Apple, dan Yandex. Keasliannya diperiksa lewat DNS, jadi perayap palsu yang hanya mengaku Googlebot tetap diblokir. Di dasbor, perayap asli berlabel seperti **Bing** sebagai ganti tombol Blokir, dan memblokirnya lewat formulir atau `threatwatch:block` ditolak.

### Serangan yang berganti IP

Batas 3 serangan per IP tidak menahan pemindai yang memakai banyak IP, masing-masing hanya untuk satu atau dua permintaan. Karena itu alamat yang dicari juga dihitung dari semua IP. Bila satu alamat serangan, misalnya `/.env`, diminta dari 5 jaringan berbeda dalam 1 jam, jaringan kelima dan seterusnya diblokir sejak permintaan pertama. Alasannya di halaman Blokir berakhiran "bergiliran dari banyak IP".

- Empat jaringan pertama tidak ikut diblokir, karena saat itu polanya belum terlihat. Bila perlu, blokir dari Log Keamanan seperti di bawah.
- Berlaku untuk semua alamat yang dicari pemindai dan untuk permintaan dari alat pemindai. IPv6 dihitung per jaringan (/64), dan isi query tidak membedakan alamatnya.
- Isian yang mirip SQL injection atau XSS tidak ikut, karena pengunjung biasa bisa menulisnya tanpa sengaja. Isiannya sendiri tetap ditolak.
- Alamat 404 biasa tidak ikut. Satu link rusak di halaman yang ramai juga diminta banyak pengunjung, dan mereka tidak boleh diblokir.
- Tidak berlaku untuk gambar, berkas yang dimuat sebuah halaman, dan jaringan yang pernah berhasil login. Batas biasa tetap berlaku untuk mereka.
- Berjalan otomatis, tanpa isian di dasbor. Angkanya `serangan_bergiliran` di `config/threatwatch.php`; 0 mematikannya.

### Memblokir banyak IP sekaligus

Saring dulu di **Log Keamanan** (jenis, status, keadaan IP, tanggal, atau pencarian), centang barisnya, pilih lamanya, lalu tekan **Blokir**.

- Yang dihitung IP-nya, bukan catatannya. Mencentang satu baris ikut mencentang baris lain dari IP yang sama.
- Alasannya menurut catatan terbaru tiap IP di antara yang dipilih.
- Yang tidak bisa dicentang: IP yang sedang diblokir, IP Anda sendiri, perayap asli, dan jaringan yang pernah berhasil login. Rekan yang salah mengetik sandinya juga tercatat sebagai login gagal, jadi jaringan seperti itu hanya bisa diblokir satu per satu dari tombol di barisnya.
- **Pilih semua N IP** tidak mengenai yang tercatat setelah halamannya dibuka.

### Link terlarang

Link yang tidak punya alasan baik untuk dibuka, jadi satu percobaan sudah cukup. Daftarnya di **Pengaturan → Link terlarang**, satu link per baris. Awalnya kosong, dan selama kosong aturan ini tidak aktif.

| Ditulis | Berlaku untuk |
|---|---|
| `/wp-admin` | link itu saja |
| `/wp-admin*` | semua yang berawalan `/wp-admin` |
| `*/wp-admin*` | sama, juga di dalam folder lain, misalnya `/blog/wp-admin` |

Bila situsnya bukan WordPress, daftar ini mencakup alamat yang paling sering dicari pemindainya. Salin seperlunya:

```
*/wp-login*
*/wp-admin*
*/wp-config*
*/wp-content/plugins/*
*/wp-content/*.php
*/wp-includes/*.php
*/wp-includes/js/json2.js
*/wp-json/batch/*
*/xmlrpc.php
*/wlwmanifest.xml
```

Seluruh `wp-json` sengaja tidak dimasukkan, karena aplikasi pembaca berita juga memintanya.

Yang tidak langsung diblokir:

- Halaman yang memang ada. Link yang mengenai halaman situs ini, atau yang terlalu luas seperti `/a*`, ditolak saat disimpan.
- Gambar, CSS, skrip, dan dokumen di `wp-content/uploads`, karena tautan lamanya masih dibuka pengunjung dan mesin pencari. Bila tetap ingin, tulis akhirannya di daftar, misalnya `*/wp-includes/js/json2.js`.
- Jaringan yang pernah berhasil login, selama catatannya masih ada di Log Keamanan. Satu IP bisa dipakai banyak orang, dan satu bookmark lama tidak boleh menutup akses semuanya. Batas serangan biasa tetap berlaku.

Mencobanya paling mudah dari ponsel dengan data seluler, lalu lepas blokirnya di halaman Blokir.

### Luar negeri

Untuk situs yang penggunanya hampir semua dari satu negara. Nyalakan di **Pengaturan → Luar negeri**, lalu pilih negara yang dikecualikan. Awalnya mati, dan yang dikecualikan hanya Indonesia.

IP dari negara lain diblokir sejak kejadian pertama: satu serangan, atau satu kali gagal login di aplikasi maupun di dasbor. Kunjungan biasa dan 404 biasa dari luar negeri tidak berubah.

Yang tetap memakai batas biasa:

- Gambar, video, dan audio yang tidak ada. Pembuat pratinjau link di media sosial memintanya sendiri.
- CSS, skrip, font, dan `/config.json` yang dimuat sebuah halaman, terbaca dari `Referer` atau `Sec-Fetch-Site` kiriman peramban. Yang diminta langsung, seperti kebiasaan pemindai, tidak dikecualikan.
- Jaringan yang pernah berhasil login, selama catatannya masih ada di Log Keamanan.
- Pengunjung yang negaranya tidak diketahui. Jaringan Tor dihitung luar negeri.

Negara dibaca dari Cloudflare (header `CF-IPCountry`, dari pilihan **IP Geolocation** yang biasanya sudah menyala), jadi aturan ini tidak bekerja di situs yang tidak lewat sana. Yang membuka servernya langsung bisa mengarang negaranya, tetapi paling jauh mendapat batas biasa.

**Tutup jalan langsung ke server.** Bila server menjawab siapa pun yang tahu IP-nya, penyerang bisa melewati Cloudflare dan tidak terkena aturan ini. Tandanya: banyak kejadian yang negaranya tidak diketahui, sementara pengunjung lain terbaca. IP server sering terbaca dari subdomain yang tidak lewat Cloudflare, misalnya `www` atau `mail`. Izinkan hanya [jaringan Cloudflare](https://www.cloudflare.com/ips/) ke situs ini, di firewall atau di pengaturan web server. IP pengirimnya ada di `CONN_REMOTE_ADDR` pada Apache, juga bila `mod_remoteip` menyala.

Sebelum ada pengguna yang login dari luar negeri, tambahkan dulu negaranya: satu kali salah sandi di sana sudah memblokir. Saat disimpan, negara Anda sendiri harus ada di daftar.

## Pemeriksaan

Menu **Pemeriksaan** mencari tanda situs yang sudah telanjur dimasuki. Yang diperiksa seluruh folder proyek (termasuk `vendor`), folder website, dan folder unggahan, tanpa `node_modules`, `.git`, dan isi `storage` lainnya. Jalan sendiri setiap 6 jam tanpa cron: menumpang kunjungan setelah halamannya terkirim, paling lama 1 detik per kunjungan. Bisa juga kapan saja lewat tombol **Periksa berkas** atau `php artisan threatwatch:scan`. Setelah pemeriksaan pertama, hanya berkas yang berubah yang dibaca ulang.

| Yang dicari | Contoh |
|---|---|
| Skrip di folder unggahan | `storage/app/public/foto.php`, atau kode PHP di dalam gambar |
| Ciri webshell, di semua berkas PHP termasuk `vendor` | kode yang menjalankan perintah kiriman pengunjung |
| Pintu belakang | skrip di folder website atau unggahan yang menyimpan kiriman siapa saja menjadi berkas |
| Halaman palsu untuk mesin pencari | skrip yang memberi Google isi berkas lain, sementara pengunjung biasa melihat situs normal |
| Skrip asing di folder website | `public/slot/index.php` |
| `.htaccess` yang disusupi | gambar dijalankan sebagai PHP, atau pengalihan khusus pengunjung dari Google |
| Sisipan judi online | beberapa frasa khasnya sekaligus, di kode atau di halaman depan saat dibuka sebagai Google. Satu berita yang menyebut satu frasa tidak kena |
| Kode yang berubah, baru, atau hilang | dibandingkan dengan isi terakhir yang Anda setujui |

- **Setelah mengunggah pembaruan**, berkas yang berubah tampil sebagai satu kelompok. Tekan **Ini pembaruan saya**, atau jalankan `php artisan threatwatch:scan --terima`.
- **Berkas yang memang sah** cukup ditekan **Tandai aman**. Bila isinya berubah, berkas itu muncul lagi.
- **Berkas yang bukan milik Anda** bisa langsung dihapus dengan tombol **Hapus**. Salinannya disimpan 30 hari di `storage/framework/threatwatch/terhapus` sebagai bukti. Bila ternyata salah hapus, buka **Kembalikan ke semula** di bagian bawah halaman, lalu tekan **Kembalikan berkasnya**.
- **Banyak sekaligus**: centang barisnya, atau cari nama foldernya lalu **Pilih semua**. Konfirmasinya menyebut jumlah berkas per folder. Pastikan foldernya bukan milik situs lain yang masih dipakai. Yang berciri webshell hanya bisa ditandai aman satu per satu.
- **Kode aplikasi yang disusupi tidak punya tombol Hapus**, karena menghapusnya membuat situs galat. Unggah lagi berkas aslinya.
- **Threatwatch tidak pernah menghapus atau mengubah berkas sendiri.** Yang ditampilkan letak, alasan, waktu berubah, dan potongan kodenya. Isi `.env` tidak pernah ditampilkan.
- **Situs lain di folder yang sama** (CodeIgniter, atau folder `public` milik Laravel lain, mis. folder subdomain di `public_html`) tidak dianggap skrip asing. Yang dicari di sana hanya ciri jahatnya, dan kode yang berubah tampil di **Kode berubah**.
- **Yang tidak diperiksa**: aplikasi lain di folder website (WordPress atau Laravel lain), dan yang ditulis di `pemeriksaan.lewati`. Namanya tetap disebut di halaman itu, dan aplikasi lain yang baru muncul dilaporkan.
- Di komputer lokal (`APP_ENV=local`) perubahan kode tidak diikuti, karena memang sering berubah. Ciri berbahaya tetap dicari.

**Batasnya.** Pemeriksaan pertama menjadikan kode yang ada saat itu sebagai patokan. Kode yang sudah disusupi sebelumnya hanya ketahuan bila cocok dengan salah satu ciri di atas, jadi pasang di atas kode yang Anda yakini bersih. Pemeriksaan ini juga tidak membaca isi database.

**Kesehatan** membuka situs Anda sendiri untuk memastikan `.env`, `.git`, dan log tidak bisa dibuka dari luar. Ini diperiksa bersama berkas.

Kolom **Aman** di daftar paket bercelah berisi versi terdekat yang celahnya sudah ditutup, bukan versi terbaru. Bila versi itu bertanda **Versi besar, perbarui manual**, misalnya Laravel 8 yang celahnya baru ditutup di Laravel 12, naikkan bertahap di komputer Anda sambil diuji. Tombol **Perbarui paket** tidak pernah memasang versi besar.

**Pembaruan** diperiksa terpisah, masing-masing dengan tombolnya sendiri, jadi tidak perlu menunggu pemeriksaan berkas:

- **Periksa celah** menanyakan celah Laravel dan paket PHP ke packagist.org. Yang dikirim hanya nama paket yang memang berasal dari Packagist, tanpa nama situs.
- **Periksa versi** menanyakan versi terbaru Threatwatch ke GitHub.

Pemeriksaan otomatis setiap 6 jam dan `threatwatch:scan` tetap mencakup semuanya. Bila packagist.org atau GitHub tidak bisa dihubungi, hasil terakhir tetap ditampilkan bersama jam pemeriksaannya.

### Kunci folder unggahan

Di Apache dan LiteSpeed aturannya sudah termasuk di blok `.htaccess`: berkas PHP dan skrip lain di folder `storage`, `upload`, dan `uploads` selalu ditolak, termasuk `foto.php.jpg`. Jawabannya 403, atau 404 bila hostingnya punya halaman galat sendiri; keduanya berarti skripnya tidak dijalankan. Gambar dan PDF tidak terpengaruh.

### nginx

nginx tidak membaca `.htaccess`. Tambahkan ini di blok `server`, **sebelum** `location ~ \.php$`, lalu muat ulang nginx:

```nginx
location ~* ^/(.+/)?(storage|uploads?)/.+(\.(php\d*|phtml|phar|pht)([./]|$)|\.(cgi|pl|py|sh|aspx?|jsp)$) {
    return 403;
}
```

## Memperbarui paket

Bila ada paket bercelah, menu **Pemeriksaan** menampilkan tombol **Perbarui paket**. Bila ada rilis baru Threatwatch, tombol **Perbarui Threatwatch** muncul di kartu **Pembaruan**. Keduanya dipasang terpisah: memperbarui yang satu tidak mengubah yang lain. Tidak perlu composer di server, dan tidak ada yang diperbarui tanpa Anda tekan.

1. Tekan tombolnya. Threatwatch menentukan versinya dulu, tanpa menyentuh situs.
2. Baca daftar versinya, lalu salin **link darurat**. Link ini hanya untuk berjaga-jaga bila situsnya galat setelah diperbarui.
3. Isi sandi dasbor, lalu tekan **Pasang sekarang**. Selama prosesnya berjalan, tombol lain di halaman itu dimatikan dan peramban meminta konfirmasi sebelum halamannya dimuat ulang. Bila tetap ditutup, prosesnya jalan terus. Bila sandinya tersimpan di peramban, isiannya terisi sendiri dan tidak ditawarkan untuk disimpan lagi.
4. Setelah selesai, coba panel admin dan unggah berkas. Bila yang diperbarui servernya, tekan **Unduh composer.lock**, taruh di proyek di komputer Anda, lalu jalankan `composer install`, supaya unggahan berikutnya tidak membawa kembali versi lama. Bila yang diperbarui proyek di komputer Anda, `composer.lock`-nya sudah ikut berubah dan tinggal di-commit.

Dari terminal: `php artisan threatwatch:update`, atau `php artisan threatwatch:update --threatwatch`.

**Pengamannya**

| Tahap | Yang dilakukan | Bila gagal |
|---|---|---|
| Menentukan versi | Hanya yang diizinkan `composer.json`, dan seperlunya. Ditolak bila ada paket yang turun versi, dibuang, atau melompat ke versi besar | situs tidak disentuh |
| Memasang | Di salinan `vendor`, bukan di yang sedang dipakai. Dibatalkan bila ada paket yang berubah di luar daftar tadi | situs tidak disentuh |
| Memeriksa | Mencari ciri webshell di paket baru, lalu menyalakan aplikasinya di proses terpisah. Halaman depan dan halaman login harus menjawab sama seperti sebelumnya | situs tidak disentuh |
| Menukar | Pengunjung melihat "Situs sedang diperbarui" sekitar 6 detik | dikembalikan otomatis |
| Membuka situs dari luar | Hasilnya dibandingkan lagi dengan sebelum diperbarui | dikembalikan otomatis |

Composer milik server dipakai bila ada dan versinya 2.7 ke atas. Bila tidak, satu berkas resminya diunduh sekali dari getcomposer.org (atau GitHub) dan dicocokkan sidik jarinya. Skrip dan plugin composer tidak dijalankan. Berkas sementaranya ditulis di folder Threatwatch sendiri, jadi `/tmp` server yang penuh atau terkunci tidak menghalangi.

**Mengembalikan paket yang lama**

- **Kembalikan ke semula** di bagian bawah halaman Pemeriksaan, lalu tekan **Kembalikan versinya**. Satu cadangan terakhir disimpan 30 hari; setelah itu tombolnya hilang.
- **Link darurat**, untuk situs yang galat setelah diperbarui. Link ini tetap bekerja walaupun Laravel tidak bisa jalan sama sekali, dan meminta konfirmasi sebelum mengubah apa pun. Begitu dasbornya terbuka dengan paket yang baru, link ini tidak berlaku lagi; bila dasbornya tidak pernah dibuka, paling lama 24 jam. Simpan seperti kata sandi.
- **Terminal**: `php artisan threatwatch:update --kembalikan`. Bila artisan pun tidak jalan:

```bash
php storage/framework/threatwatch/pembaruan/pembaru.php --kembalikan
```

**Syarat dan batasnya**

- `proc_open` aktif untuk situs web dan terminal, PHP terminal punya ekstensi curl dan zip, `composer.json` dan `composer.lock` ada di server **dan seiring dengan `vendor`-nya** (unggah ketiganya bersama), folder proyek bisa ditulis, dan situsnya bisa dibuka dari servernya sendiri (dicoba sampai tiga kali, dan setiap jawaban 403 diulang dengan sambungan baru karena IP keluar server bisa berganti-ganti; bila tetap tidak bisa, pembaruannya dibatalkan sebelum apa pun diubah, dan sebabnya ditulis). Bila ada yang kurang, dasbor menuliskan sebabnya dan memberi perintah untuk dijalankan di komputer Anda.
- `public/index.php` harus memuat `storage/framework/maintenance.php` seperti bawaan Laravel. Ini dipastikan sebelum apa pun ditukar.
- Yang diuji otomatis hanya halaman depan dan rute bernama `login`.
- Paket JavaScript, versi PHP, dan berkas yang diterbitkan paket ke folder `public` tidak ikut diperbarui.

## Mengunduh catatan

**Pemeriksaan → Unduh JSON** mengunduh semua berkas berbahaya dari pemeriksaan terakhir, juga yang tidak muat di halamannya: letak, jenis temuan, potongan kode, kapan berubah, dan ukurannya, dengan jumlah per jenis dan per folder. Yang sudah ditandai aman tidak ikut. Tombolnya muncul bila ada temuan.

**Log Keamanan → Unduh JSON** mengunduh catatan yang cocok dengan saringan yang sedang dibuka (jenis, status, keadaan IP, tanggal, dan pencarian): semuanya, 50, 100, atau 200 yang terbaru, atau jumlah yang Anda ketik sendiri (paling banyak sebanyak catatan yang cocok). Berkasnya juga memuat aturan yang berlaku, jumlah per jenis dan per IP, serta daftar blokir, sehingga cukup untuk menilai apakah ada pengunjung biasa yang dianggap penyerang.

Isi berkas Log Keamanan adalah data pengunjung: alamat IP, serta nama atau email yang dipakai saat login. Berkas Pemeriksaan menyebut letak berkas yang bisa disalahgunakan orang lain. Bagikan keduanya seperlunya.

## Notifikasi Telegram

Diatur di dasbor, menu **Notifikasi**. Tidak perlu `.env`, antrean, atau cron.

1. Di Telegram, buka [@BotFather](https://t.me/BotFather), kirim `/newbot`, lalu isi nama dan username-nya (diakhiri `bot`). Salin tokennya.
2. Buat grup **privat**, lalu nyalakan **Topik** di pengaturan grupnya.
3. Tambahkan bot itu sebagai admin grup dengan izin **Kelola topik**.
4. Kirim satu pesan di grup, tekan pesannya, lalu pilih **Salin link**. Bentuknya seperti `https://t.me/c/1234567890/5`.
5. Isi token dan link itu di menu Notifikasi, lalu **Simpan**. Topik untuk situs ini dibuat sendiri, dan pesan uji langsung masuk ke sana.

**Banyak situs, satu grup.** Pakai bot dan grup yang sama di setiap situs. Masing-masing mendapat topik bernama domainnya (dari `APP_URL`), jadi notifikasinya tidak bercampur dan tiap topik bisa dibisukan sendiri.

- Topiknya boleh diganti nama di Telegram. Bila dihapus, topik baru dibuat saat ada notifikasi berikutnya.
- Untuk memakai topik yang sudah ada, misalnya setelah Telegram diputuskan lalu disambung lagi, tempel **link topiknya**.
- Bila bot belum punya izin **Kelola topik**, pesannya masuk ke General. Beri izinnya, lalu tekan **Kirim pesan uji**.
- Channel juga bisa, dengan izin memposting pesan. Channel tidak punya topik, jadi beberapa situs di channel yang sama akan bercampur; nama dan domainnya tertulis di setiap pesan.
- Untuk chat pribadi, tekan **Mulai** di chat bot, lalu isi Chat ID Anda: angka setelah `"chat":{"id":` di `https://api.telegram.org/bot123456789:AAE…/getUpdates` (kata `bot` langsung diikuti token Anda).

Gambar untuk foto bot dan grup tersedia di folder [`art`](art).

| Notifikasi | Kapan |
|---|---|
| IP diblokir otomatis | saat itu juga, tanpa bunyi |
| Usulan blokir baru | saat itu juga, di mode Pantau, tanpa bunyi |
| Login mencurigakan | berhasil setelah banyak salah sandi, atau masuk ke dasbor dari IP baru |
| Temuan pemeriksaan | berkas berbahaya, kode yang berubah, atau celah paket tingkat tinggi. Sekali per temuan, digabung dalam satu pesan |
| Pengaturan keamanan berubah | mode, sandi dasbor, link login, atau tujuan notifikasi diganti |
| Ringkasan harian | kejadian kemarin, dikirim oleh kunjungan pertama setelah jam 07.00, tanpa bunyi |

- Tiga IP pertama dikirim satu per satu. Berikutnya digabung, paling sering satu pesan per 10 menit.
- Pesan dikirim setelah halaman sampai ke pengunjung. Bila Telegram tidak bisa dihubungi, pesannya dicoba lagi 5 menit kemudian.
- Token disimpan terenkripsi dengan `APP_KEY`. Bila `APP_KEY` diganti, isi lagi tokennya.
- IP dan nama login yang dicoba ikut terkirim ke Telegram. Sandi, link login, dan isi form tidak pernah.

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
php artisan threatwatch:scan            # tambahkan --terima setelah mengunggah pembaruan
php artisan threatwatch:update          # perbarui paket bercelah; --threatwatch, --kembalikan
php artisan threatwatch:password
php artisan threatwatch:link            # tambahkan --baru untuk menggantinya
```

## Mengatur

Semua pilihan dijelaskan di `config/threatwatch.php`. Yang paling sering dipakai:

- `tampilan`: nama, logo, dan warna. Warna itu juga menjadi latar sidebar dan halaman login, jadi pilih yang gelap.
- `tampilan.tema`: bawaannya `ikut`, yaitu mengikuti mode terang atau gelap yang sedang dipakai di aplikasi, dan terang bila aplikasi tidak punya pilihan tema. Isi `terang` atau `gelap` untuk memaksanya. Bila aplikasi menyimpan temanya dengan nama lain, tambahkan ke `kunci_tema`.
- `zona_waktu`: bawaannya `Asia/Makassar`. Jam di dasbor diberi akhiran WIB, WITA, atau WIT sesuai isinya.
- `kecualikan`: alamat yang polanya tidak diperiksa.
- `matikan_aturan`: mematikan satu jenis deteksi yang sering keliru di proyek itu.
- `simpan_hari` dan `simpan_baris`: catatan disimpan 14 hari, paling banyak 20.000 baris.
- `pemeriksaan.setiap_jam`: bawaannya 6. Isi `0` bila hanya ingin memeriksa dari dasbor atau terminal.
- `pemeriksaan.lewati`: berkas atau folder yang tidak diperiksa, misalnya `'public/arsip/*'`.

Angka untuk menu admin proyek Anda (blokir otomatis 24 jam terakhir dan usulan yang belum diputuskan): `Threatwatch\Threatwatch::jumlahBaru()`.

## Memperbarui

Dari dasbor: tombol **Perbarui Threatwatch** di **Pemeriksaan** (lihat [Memperbarui paket](#memperbarui-paket)). Tabel dan blok `.htaccess`-nya ikut diperbarui. Dengan composer:

```bash
composer update icangg05/laravel-threatwatch
php artisan threatwatch:install --force
```

Perintah kedua menambah tabel dan kolom yang baru, memperbarui blok `.htaccess` di folder website, dan menampilkan link login. Akun, sandi, dan pengaturannya tidak berubah. Nilai awal yang baru hanya berlaku untuk pemasangan baru, jadi angka yang sudah ada di Pengaturan atau `config/threatwatch.php` proyek tetap dipakai.

Tanpa perintah kedua, blok `.htaccess` yang lama tetap bekerja, tetapi aturan barunya belum berlaku. **Beranda** memberi tahu, dengan tombol **Perbarui**.

Bila servernya memakai `php artisan optimize`, jalankan `php artisan optimize:clear` lalu `php artisan optimize` sesudahnya.

## Yang perlu diketahui

- **Halaman cache yang dikirim langsung oleh Apache atau Cloudflare tidak diperiksa**, karena tidak lewat Laravel. Halaman yang dikirim Cloudflare juga tetap terbuka bagi IP yang diblokir.
- **Satu IP bisa dipakai banyak orang**: jaringan bersama, wifi umum, dan operator seluler. Pilih lama blokir yang wajar, dan masukkan IP tetap yang Anda percaya ke daftar putih. Batas permintaan per menit juga dihitung per IP.
- IPv6 dihitung dan diblokir satu jaringan (/64), karena alamat setiap perangkat berganti-ganti. Bila kelompok ketiga dan keempatnya nol, blok `.htaccess` hanya mengenali alamat yang persis sama; halaman yang lewat Laravel tetap tertutup untuk seluruh jaringannya.
- Log Keamanan mencatat login yang memakai sandi. Login "Ingat saya" di aplikasi, yang dipulihkan Laravel tanpa sandi, tidak dicatat.
- Kiriman form dari pengguna yang sudah login tidak diperiksa, karena editor di panel admin memang mengirim HTML.
- Ini lapisan tambahan. Validasi, kueri berparameter, dan pembaruan Laravel tetap wajib. Banjir permintaan besar (DDoS) adalah urusan Cloudflare.

## Mengembangkan

```bash
composer install
vendor/bin/phpunit
```

Pola deteksi ada di `src/Detektor.php`. Setiap pola baru wajib disertai contoh di `tests/DetektorTest.php`: yang harus kena dan yang tidak boleh kena.

## Bahan pihak ketiga

- Font Roboto, lisensi SIL OFL 1.1 (`resources/fonts/LICENSE`).
- Bendera dari country-flag-icons, lisensi MIT (`resources/bendera/LICENSE`).
