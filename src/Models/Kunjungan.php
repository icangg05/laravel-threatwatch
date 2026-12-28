<?php

namespace Threatwatch\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;

class Kunjungan extends Model
{
  public const JENIS = [
    'serangan' => 'Serangan',
    'login_gagal' => 'Login gagal',
    'login_berhasil' => 'Login berhasil',
    'tidak_ada' => 'Tidak ditemukan',
    'diblokir' => 'Diblokir',
    'dibatasi' => 'Beruntun',
  ];

  /** Yang disebut "mencurigakan" di grafik menu samping, dan yang dihitung di urutan IP dan negara. */
  public const MENCURIGAKAN = ['serangan', 'login_gagal', 'diblokir'];

  /** Isi kolom aturan untuk login ke dasbor Threatwatch sendiri. */
  public const LOGIN_DASBOR = 'Login dasbor Threatwatch';

  protected $table = 'threatwatch_kunjungan';

  protected $guarded = [];

  public $timestamps = false;

  protected $casts = ['waktu' => 'datetime', 'status' => 'integer', 'memblokir' => 'boolean'];

  /** Nama ikon untuk jenis kejadian (resources/views/ikon.blade.php). */
  public const IKON = [
    'serangan' => 'peringatan',
    'login_gagal' => 'kunci',
    'login_berhasil' => 'masuk',
    'tidak_ada' => 'tanya',
    'diblokir' => 'blokir',
    'dibatasi' => 'cepat',
  ];

  /** Yang tidak menyimpan alasan, juga catatan lama, diberi keterangan menurut kejadiannya. */
  public function alasan(): ?string
  {
    return $this->aturan ?: match ($this->jenis) {
      'tidak_ada' => preg_match('~\.(?!html?$)[a-z][a-z0-9]{1,4}$~i', Str::before($this->alamat, '?')) ? 'Gambar atau berkas tidak ada' : 'Halaman tidak ada',
      'login_berhasil' => 'Login aplikasi',
      'diblokir' => 'IP sedang diblokir',
      default => null,
    };
  }

  /** Tulisan di sebelah jenisnya. Alasan blokir bukan penilaian atas permintaan yang ditolak, jadi tempatnya di rincian. */
  public function keterangan(): ?string
  {
    return $this->jenis === 'diblokir' ? 'Ditolak, IP sudah diblokir' : $this->alasan();
  }

  /** Alasan yang diisikan ke formulir Blokir bila IP-nya diblokir dari baris ini. */
  public function alasanBlokir(): string
  {
    return match ($this->jenis) {
      'login_gagal' => 'Tebak password login',
      'tidak_ada' => 'Banyak 404, pemindai otomatis',
      'login_berhasil' => '',
      default => (string) $this->alasan(),
    };
  }

  /** Cuplikan serangannya, kecuali sudah terbaca di alamatnya. */
  public function cuplikan(): ?string
  {
    return $this->rincian !== null && ! str_contains(strtolower($this->alamat), strtolower($this->rincian)) ? $this->rincian : null;
  }

  /** "Chrome 143 · Windows" dari User-Agent; bot dan alat ditampilkan apa adanya. */
  public function peramban(): string
  {
    $agen = (string) $this->agen;
    if ($agen === '') {
      return 'Tanpa identitas';
    }
    if (preg_match('~[\w.-]*(bot|crawl|spider|slurp|curl|wget|python|go-http|java/|okhttp|scan|http-?client|guzzle)[\w./-]*~i', $agen, $m)) {
      return mb_strimwidth($m[0], 0, 40, '…');
    }

    $sistem = match (true) {
      str_contains($agen, 'Android') => 'Android',
      (bool) preg_match('~iPhone|iPad~', $agen) => 'iOS',
      str_contains($agen, 'Windows') => 'Windows',
      str_contains($agen, 'Mac OS X') => 'macOS',
      str_contains($agen, 'Linux') => 'Linux',
      default => null,
    };
    foreach (['Edge' => 'Edg[A-Z]*', 'Opera' => 'OPR', 'Samsung Internet' => 'SamsungBrowser', 'Firefox' => '(?:Firefox|FxiOS)', 'Chrome' => '(?:Chrome|CriOS)', 'Safari' => 'Version'] as $nama => $pola) {
      if (preg_match("~\b$pola/(\d+)~", $agen, $m)) {
        return "$nama {$m[1]}" . ($sistem ? " · $sistem" : '');
      }
    }

    return $sistem ?? mb_strimwidth($agen, 0, 40, '…');
  }
}
