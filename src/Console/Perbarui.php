<?php

namespace Threatwatch\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Sleep;
use Threatwatch\Htaccess;
use Threatwatch\Notifikasi;
use Threatwatch\Pembaru;
use Threatwatch\Pemeriksa;

/** Sama dengan tombol Perbarui dan Kembalikan di dasbor. --langkah dijalankan pembaru.php, dari vendor yang sedang terpasang. */
final class Perbarui extends Command
{
  protected $signature = 'threatwatch:update
    {--threatwatch : Perbarui Threatwatch, bukan paket yang bercelah}
    {--kembalikan : Kembalikan paket seperti sebelum pembaruan terakhir}
    {--ya : Pasang tanpa bertanya}
    {--langkah= : Dipakai proses pembaruannya sendiri}
    {--hasil= : Dipakai proses pembaruannya sendiri}';

  protected $description = 'Perbarui paket yang punya celah keamanan, dengan cadangan dan kembali otomatis';

  public function handle(Pembaru $pembaru, Pemeriksa $pemeriksa, Htaccess $htaccess, Notifikasi $notifikasi): int
  {
    return match (true) {
      $this->option('langkah') === 'periksa' => $this->periksaBaru(),
      $this->option('langkah') === 'selesai' => $this->selesaikan($pemeriksa, $htaccess, $notifikasi),
      (bool) $this->option('kembalikan') => $this->ikuti($pembaru->kembalikan('terminal')),
      default => $this->perbarui($pembaru, $pemeriksa),
    };
  }

  private function perbarui(Pembaru $pembaru, Pemeriksa $pemeriksa): int
  {
    $jenis = $this->option('threatwatch') ? 'threatwatch' : 'paket';
    if ($jenis === 'paket' && empty(Pemeriksa::hasil()['luar']['paket']['paket'])) {
      $pemeriksa->perbaruiPaket();
    }
    if ($this->ikuti($pembaru->rencana($jenis, 'terminal')) !== self::SUCCESS) {
      return self::FAILURE;
    }

    $s = Pembaru::keadaan();
    $this->line("  $s[composer]");
    $this->table(['Paket', 'Sekarang', 'Menjadi'], array_map(fn ($u) => [$u['nama'], $u['dari'] ?? '(baru)', $u['ke']], $s['ubah']));
    foreach ($s['manual'] as $m) {
      $this->components->warn("$m[nama] $m[versi] tetap bercelah: " . ($m['aman'] ? "perlu $m[aman], yang belum diizinkan composer.json." : 'belum ada perbaikannya.'));
    }
    $this->line(['  Link darurat, berlaku sampai dasbornya dibuka dengan paket yang baru, paling lama 24 jam:', '  ' . Pembaru::linkDarurat($s['darurat'])]);
    if (! $this->option('ya') && ! $this->confirm('Pasang sekarang? Situsnya ditutup beberapa detik saat paketnya ditukar.')) {
      Pembaru::tutup();

      return self::FAILURE;
    }

    return $this->ikuti($pembaru->pasang($s['id'], 'terminal'));
  }

  /** Tampilkan kemajuan prosesnya sampai selesai. */
  private function ikuti(?string $galat): int
  {
    if ($galat !== null) {
      $this->components->error($galat);

      return self::FAILURE;
    }

    $tulisan = null;
    while (($s = Pembaru::keadaan()) && $s['selesai'] === null) {
      if ($s['tulisan'] !== $tulisan) {
        $this->line("  {$s['tulisan']}…");
        $tulisan = $s['tulisan'];
      }
      Sleep::for(300)->milliseconds();
    }

    $baik = $s && ($s['selesai'] === 'siap' || $s['selesai'] === 'baik' || ($s['selesai'] === 'kembali' && $s['galat'] === null));
    match (true) {
      ! $baik => $this->components->error(($s['galat'] ?? 'Prosesnya terputus.') . ($s && $s['selesai'] === 'kembali' ? ' Paket yang lama sudah dikembalikan.' : '')),
      $s['selesai'] === 'baik' => $this->components->info('Selesai. Coba juga unggah berkas dan panel adminnya. Untuk mengembalikan: php artisan threatwatch:update --kembalikan'),
      $s['selesai'] === 'kembali' => $this->components->info('Paket yang lama sudah dikembalikan.'),
      default => null,
    };
    empty($s['rinci']) || $this->line($s['rinci']);

    return $baik ? self::SUCCESS : self::FAILURE;
  }

  /** Dijalankan sebelum paketnya ditukar. */
  private function periksaBaru(): int
  {
    $temuan = Pembaru::periksaBaru();
    $this->line($temuan);

    return $temuan ? self::FAILURE : self::SUCCESS;
  }

  /** Dijalankan setelah situsnya dibuka lagi: menyetujui kode yang ditukar, mencocokkan ulang paketnya, dan mengabarkannya. */
  private function selesaikan(Pemeriksa $pemeriksa, Htaccess $htaccess, Notifikasi $notifikasi): int
  {
    $s = Pembaru::keadaan() ?? [];
    $hasil = (string) $this->option('hasil');
    $berkas = [];
    if ($hasil === 'baik' && ($s['jenis'] ?? null) === 'threatwatch' && ($letak = $htaccess->tanya()) && $letak['apache'] && Htaccess::keadaan($letak) !== 'belum') {
      $htaccess->pasang($letak['folder'], $letak['akar']);
      $berkas = array_filter([realpath("$letak[folder]/.htaccess")]);
    }
    $pemeriksa->setujuiPembaruan($berkas);
    $pemeriksa->perbaruiPaket();
    $notifikasi->pembaruan($hasil, $s['ubah'] ?? [], $s['galat'] ?? null, $s['oleh'] ?? 'terminal');
    $notifikasi->kirim();

    return self::SUCCESS;
  }
}
