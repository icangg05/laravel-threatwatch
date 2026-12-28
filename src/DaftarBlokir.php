<?php

namespace Threatwatch;

use Illuminate\Support\Facades\File;
use Symfony\Component\HttpFoundation\IpUtils;
use Threatwatch\Models\Blokir;
use Throwable;

/**
 * IP yang ditolak. Yang berlaku adalah BERKASNYA di storage/framework/threatwatch/blokir: dibaca middleware Penjaga dan
 * blok .htaccess, jadi halaman yang dikirim Apache dari cache ikut tertutup dan blokir tetap jalan saat database mati.
 * Tabel threatwatch_blokir menyimpan riwayatnya.
 *
 * Nama berkas = REMOTE_ADDR persis seperti ditulis Apache. IPv6 mendapat berkas kedua bernama awalan /64-nya.
 * Jalan darurat: hapus berkasnya (lewat File Manager), dan IP itu langsung bisa masuk lagi.
 */
final class DaftarBlokir
{
  /** dilepas_oleh untuk baris yang digantikan blokir berikutnya; selain ini berarti sengaja dilepas. */
  public const DIGANTI = 'diganti blokir baru';

  /** blokir() yang terakhir memang memblokirnya; false = ditolak, atau permintaan lain yang datang bersamaan sudah duluan. */
  public bool $baru = false;

  /** @return array{ip:string, sampai:?int, alasan:string}|null */
  public function periksa(string $ip): ?array
  {
    if (! is_dir($this->folder())) {
      $this->pulihkan();
    }

    foreach (array_unique([$ip, AlamatIp::jaring($ip)]) as $nama) {
      if (! $data = $this->baca($this->folder() . "/$nama")) {
        continue;
      }
      if (! $this->berakhir($data)) {
        return $data;
      }
      File::delete($this->folder() . "/$nama");
    }

    return null;
  }

  /**
   * @param  int|null  $detik  null = permanen
   * @param  bool  $terperiksa  sudah pasti bukan perayap asli, karena sedang diblokir atau diusulkan
   * @return string|null alasan IP ini tidak boleh diblokir, atau null bila berhasil
   */
  public function blokir(string $ip, ?int $detik, string $alasan, string $sumber = 'otomatis', ?string $oleh = null, bool $terperiksa = false): ?string
  {
    $this->baru = false;
    $ip = AlamatIp::baku($ip) ?? '';
    if ($tolak = $this->alasanTidakBoleh($ip)) {
      return $tolak;
    }
    // Yang otomatis sudah diperiksa di Penilai. Pemeriksaannya lewat DNS, dan bisa beberapa detik per IP.
    if ($sumber === 'manual' && ! $terperiksa && $mesin = app(BotResmi::class)->milik($ip)) {
      return "Ini perayap asli $mesin, sudah diperiksa lewat DNS. Bila diblokir, situs ini bisa hilang dari pencarian $mesin.";
    }

    $sampai = $detik === null ? null : now()->addSeconds($detik);
    $jaring = AlamatIp::jaring($ip);
    Threatwatch::siapkan('blokir');
    // Permintaan lain yang datang bersamaan sudah memblokirnya: satu kejadian cukup satu hukuman, satu riwayat, dan satu kabar.
    $this->baru = $this->bergiliran(function () use ($ip, $jaring, $sampai, $alasan, $sumber) {
      if ($sumber !== 'manual' && $this->periksa($ip)) {
        return false;
      }
      $this->tulis($ip, $jaring, $sampai?->getTimestamp(), $alasan);

      return true;
    });
    if (! $this->baru) {
      return null;
    }

    if ($sumber !== 'manual') {
      app(Notifikasi::class)->ip('blokir', new Blokir(compact('ip', 'jaring', 'alasan', 'sampai')));
    }

    // Riwayat lama jaringan ini (termasuk usulan) digantikan yang baru.
    $this->riwayat(function () use ($ip, $jaring, $alasan, $sumber, $oleh, $sampai) {
      Blokir::where('jaring', $jaring)->whereNull('dilepas_pada')->update(['dilepas_pada' => now(), 'dilepas_oleh' => self::DIGANTI]);
      Blokir::create(compact('ip', 'jaring', 'sumber', 'oleh', 'sampai') + ['alasan' => mb_substr($alasan, 0, 150), 'dibuat_pada' => now()]);
    });

    return null;
  }

  /** Mode pantau: catat bahwa IP ini seharusnya diblokir, tanpa menolaknya. */
  public function usulkan(string $ip, string $alasan): void
  {
    if ($this->alasanTidakBoleh($ip)) {
      return;
    }

    $this->riwayat(function () use ($ip, $alasan) {
      if (Blokir::where('jaring', AlamatIp::jaring($ip))->whereNull('dilepas_pada')->exists()) {
        return;
      }
      app(Notifikasi::class)->ip('usulan', Blokir::create([
        'ip' => $ip, 'jaring' => AlamatIp::jaring($ip), 'alasan' => mb_substr($alasan, 0, 150),
        'sumber' => 'otomatis', 'usulan' => true, 'dibuat_pada' => now(),
      ]));
    });
  }

  public function lepas(string $ip, ?string $oleh = null): void
  {
    $jaring = AlamatIp::jaring(AlamatIp::baku($ip) ?? $ip);
    foreach ($this->berkas() as $berkas) {
      if ($berkas === $jaring || AlamatIp::jaring(AlamatIp::baku($berkas) ?? '') === $jaring) {
        File::delete($this->folder() . "/$berkas");
      }
    }

    $this->riwayat(fn () => Blokir::where('jaring', $jaring)->whereNull('dilepas_pada')->update(['dilepas_pada' => now(), 'dilepas_oleh' => $oleh]));
  }

  /** IP ini tidak boleh diblokir karena …; null = boleh. */
  public function alasanTidakBoleh(string $ip): ?string
  {
    return match (true) {
      AlamatIp::baku($ip) === null => 'Bukan alamat IP yang benar.',
      AlamatIp::cloudflare($ip) => 'IP ini milik Cloudflare. Memblokirnya menutup situs bagi banyak pengunjung.',
      $ip === request()->server('SERVER_ADDR') => 'IP ini milik server situs ini sendiri.',
      $this->putih($ip) => 'IP ini ada di daftar putih.',
      AlamatIp::lokal($ip) && ! config('threatwatch.blokir_ip_lokal') => 'IP lokal tidak bisa diblokir.',
      default => null,
    };
  }

  public function putih(string $ip): bool
  {
    $daftar = array_filter((array) app(Pengaturan::class)->ambil('daftar_putih'));

    return $daftar !== [] && IpUtils::checkIp($ip, array_values($daftar));
  }

  /** Buang berkas yang masa blokirnya habis, paling sering sekali semenit (Apache tidak membaca tanggalnya). */
  public function rapikan(): void
  {
    $tanda = Threatwatch::folder('dirapikan');
    if (! is_dir($this->folder()) || (is_file($tanda) && time() - filemtime($tanda) < 60)) {
      return;
    }

    @touch($tanda);
    foreach ($this->berkas() as $berkas) {
      $data = $this->baca($this->folder() . "/$berkas");
      if ($data && $this->berakhir($data)) {
        File::delete($this->folder() . "/$berkas");
      }
    }
  }

  /** Blokir yang berkasnya dihapus tangan (jalan darurat) ditandai selesai di riwayat. */
  public function selaraskan(): void
  {
    foreach (Blokir::aktif()->get() as $blokir) {
      if (! is_file($this->folder() . "/{$blokir->jaring}")) {
        $blokir->update(['dilepas_pada' => now(), 'dilepas_oleh' => 'berkasnya dihapus']);
      }
    }
  }

  /** Seluruh foldernya hilang (mis. storage dikosongkan saat deploy): dibuat lagi dari riwayat. */
  private function pulihkan(): void
  {
    Threatwatch::siapkan('blokir');
    $this->riwayat(function () {
      foreach (Blokir::aktif()->get() as $b) {
        $this->tulis($b->ip, $b->jaring, $b->sampai?->getTimestamp(), $b->alasan);
      }
    });
  }

  /** Lewat berkas sementara, jadi permintaan lain tidak pernah membaca berkas yang baru terisi separuh. */
  private function tulis(string $ip, string $jaring, ?int $sampai, string $alasan): void
  {
    $isi = json_encode(compact('ip', 'sampai', 'alasan'), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    foreach (array_unique([$ip, $jaring]) as $nama) {
      File::replace($this->folder() . "/$nama", $isi, 0644);
    }
  }

  /** Satu per satu, juga antara permintaan yang datang bersamaan. Bila kuncinya tidak bisa dibuat, tetap dikerjakan. */
  private function bergiliran(callable $kerja): bool
  {
    $kunci = @fopen(Threatwatch::folder('blokir.kunci'), 'c');
    $kunci && flock($kunci, LOCK_EX);
    try {
      return $kerja();
    } finally {
      $kunci && fclose($kunci);
    }
  }

  private function baca(string $berkas): ?array
  {
    $isi = is_file($berkas) ? @file_get_contents($berkas) : false;
    if ($isi === false) {
      return null;
    }

    // Berkas kosong atau rusak (mis. dibuat tangan) tetap berarti diblokir, sama seperti di mata Apache.
    return (array) json_decode($isi, true) + ['ip' => basename($berkas), 'sampai' => null, 'alasan' => ''];
  }

  private function berakhir(array $data): bool
  {
    return $data['sampai'] !== null && $data['sampai'] <= now()->getTimestamp();
  }

  /** @return list<string> */
  private function berkas(): array
  {
    return is_dir($this->folder()) ? array_values(array_diff(scandir($this->folder()) ?: [], ['.', '..'])) : [];
  }

  private function folder(): string
  {
    return Threatwatch::folder('blokir');
  }

  /** Riwayat tidak boleh menggagalkan pemblokiran: tabel belum ada atau database mati, diamkan. */
  private function riwayat(callable $kerja): void
  {
    try {
      $kerja();
    } catch (Throwable) {
    }
  }
}
