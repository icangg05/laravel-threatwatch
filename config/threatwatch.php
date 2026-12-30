<?php

return [
  /*
  | Sakelar utama. false = tidak ada pemeriksaan, pencatatan, atau pemblokiran sama sekali di sisi PHP.
  | (Blok .htaccess tetap menolak IP yang berkas blokirnya masih ada.)
  */
  'aktif' => (bool) env('THREATWATCH_AKTIF', true),

  /*
  | Alamat dasbor. Akunnya terpisah dari akun aplikasi: dibuat php artisan threatwatch:install, dan sandinya diganti
  | dari dasbor (menu Pengaturan) atau dengan php artisan threatwatch:password. Halaman loginnya hanya terbuka lewat link
  | bertoken (alamat ini + /token); lupa linknya: php artisan threatwatch:link.
  */
  'alamat' => env('THREATWATCH_ALAMAT', 'threatwatch'),

  'tampilan' => [
    'nama' => env('APP_NAME', 'Laravel'),
    'logo' => null,          // null = logo Threatwatch; atau alamat gambar lain, mis. '/img/logo.svg'
    'warna' => '#173454',    // warna lambang, tombol utama, dan halaman masuk

    // 'ikut' = mengikuti tema yang sedang dipakai di aplikasi ini, dan terang bila aplikasinya tidak punya pilihan tema.
    // 'terang' atau 'gelap' = selalu itu. Tombol di dasbor bisa mengubahnya untuk peramban masing-masing.
    'tema' => 'ikut',
    // Nama penyimpanan (localStorage) tempat aplikasi menaruh pilihan temanya; yang pertama ditemukan dipakai.
    'kunci_tema' => ['theme', 'appearance', 'tema', 'color-theme', 'flux.appearance', 'hs_theme'],
  ],

  'zona_waktu' => env('THREATWATCH_ZONA_WAKTU', 'Asia/Makassar'),

  /*
  | Tiga kali salah sandi menahan login aplikasi 60 detik (per nama dan jaringan). 'otomatis' = hanya bila aplikasinya
  | belum menahan sendiri; true = selalu; false = tidak pernah.
  */
  'tahan_login' => 'otomatis',

  /*
  | Penebak sandi yang terus berganti IP: setelah satu akun gagal login sekian kali dalam 1 jam dari minimal 5 jaringan,
  | hanya perangkat dan jaringan yang pernah berhasil login yang bisa mencobanya. 0 = mati.
  */
  'jaga_akun' => 10,

  /*
  | Penyerang yang bergiliran memakai banyak IP: bila satu alamat serangan (mis. /.env) diminta dari sekian jaringan berbeda
  | dalam 1 jam, jaringan yang kesekian itu dan seterusnya diblokir sejak permintaan pertama. 0 = mati.
  */
  'serangan_bergiliran' => 5,

  /*
  | Nilai awal aturan. Semuanya bisa diubah dari dasbor (menu Pengaturan); nilai dari dasbor mengalahkan yang di sini.
  | Mode "pantau": pola serangan, banyak 404, dan permintaan beruntun hanya dicatat dan diusulkan untuk diblokir.
  | Mode "lindungi": langsung ditolak dan diblokir. Blokir karena login dan blokir manual berlaku di kedua mode.
  */
  'aturan' => [
    'mode' => 'pantau',
    'serangan' => 3,                 // serangan dalam 1 jam; yang sama persis tetap dihitung setiap kali
    'lama_blokir' => 2 * 86400,      // detik; blokir pertama karena serangan atau banyak 404
    'bertingkat' => true,            // IP yang kembali diblokir lebih lama: serangan 7 lalu 30 hari, login 6 jam lalu 1 hari
    'link_terlarang' => [],          // diblokir sejak percobaan pertama bila halamannya tidak ada, mis. '*/wp-login*'; * = apa saja
    'lama_blokir_link' => 86400,     // detik; blokir pertama karena link terlarang
    'luar_negeri' => false,          // serangan atau gagal login dari negara lain diblokir sejak kejadian pertama (perlu Cloudflare)
    'negara_kecuali' => ['ID'],      // kode negara yang tetap memakai batas biasa
    'lama_blokir_luar' => 86400,     // detik; blokir pertama karena aturan luar negeri
    'banyak_404' => 30,              // alamat berbeda yang tidak ada dalam 1 menit, selain gambar, CSS, dan skrip
    'permintaan_per_menit' => 240,
    'gagal_login' => 6,              // kali salah sandi dalam 1 jam
    'lama_blokir_login' => 3600,     // detik; blokir pertama karena salah sandi atau nama terlarang
    'nama_terlarang' => ['admin', 'administrator', 'root', 'test', 'user', 'webmaster', 'superadmin'],
    'daftar_putih' => [],            // IP atau rentang, mis. '203.0.113.7', '198.51.100.0/24'
    'langsung' => true,              // data di dasbor diperbarui sendiri setiap 5 detik
    'lama_ingat' => 30 * 86400,      // detik; berlakunya "Ingat saya" di halaman login dasbor
  ],

  /*
  | Alamat yang tidak diperiksa polanya dan tidak dihitung 404-nya (pola Request::is). Pemblokiran dan batas permintaan
  | tetap berlaku.
  */
  'kecualikan' => [],

  /* Aturan deteksi yang dimatikan: wordpress, webshell, rahasia, aplikasi, cadangan, sqli, xss, lfi, rce, unggahan, pemindai. */
  'matikan_aturan' => [],

  /* Guard yang dianggap "sudah login": kiriman form mereka tidak diperiksa, karena editor memang mengirim HTML. */
  'guard' => [null],

  /* Lama dan jumlah catatan Log Keamanan yang disimpan. */
  'simpan_hari' => 14,
  'simpan_baris' => 20000,

  /*
  | IP lokal dan privat (127.0.0.1, 172.16.x, 192.168.x) tidak pernah diblokir: bila server berada di belakang proxy yang
  | belum dikenali, semua pengunjung tampak ber-IP itu. Nyalakan hanya untuk mencoba-coba di komputer sendiri.
  */
  'blokir_ip_lokal' => (bool) env('THREATWATCH_BLOKIR_IP_LOKAL', false),

  /*
  | Notifikasi Telegram diatur dari dasbor (menu Notifikasi). Alamat API-nya hanya perlu diganti bila servernya harus
  | lewat perantara untuk menghubungi Telegram.
  */
  'telegram_api' => env('THREATWATCH_TELEGRAM_API', 'https://api.telegram.org'),

  /*
  | Menu Pemeriksaan: webshell, kode yang berubah, sisipan judi online, dan paket bercelah. Jalan sendiri setiap sekian jam,
  | menumpang kunjungan setelah halamannya terkirim; 0 = hanya dari dasbor atau php artisan threatwatch:scan.
  | `lewati`: yang tidak diperiksa (pola Str::is), dari akar proyek atau folder website, mis. 'public/arsip/*'.
  */
  'pemeriksaan' => [
    'setiap_jam' => 6,
    'lewati' => [],
  ],

  /* Jaringan Cloudflare (https://www.cloudflare.com/ips/). Header CF-Connecting-IP hanya dipercaya dari sini. */
  'cloudflare' => [
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
    '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
  ],
];
