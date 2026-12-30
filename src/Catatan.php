<?php

namespace Threatwatch;

use Illuminate\Http\Request;
use Threatwatch\Models\Kunjungan;

/** Apa yang diketahui tentang permintaan yang sedang berjalan; biasanya ditulis ke database setelah respons terkirim. */
final class Catatan
{
  /** Isi kolom aturan untuk login gagal yang namanya memang milik sebuah akun. */
  public const SANDI_SALAH = 'Sandi salah';

  public ?string $jenis = null;

  public ?string $aturan = null;

  public ?string $rincian = null;

  public ?string $pengguna = null;

  /** Nama yang dipakai login gagal memang milik sebuah akun. */
  public bool $akunAda = false;

  /** Bagian depan email yang dipakai login gagal, bila itu nama terlarang (PantauLogin::namaDepan). */
  public ?string $namaDepan = null;

  public ?Temuan $temuan = null;

  /** Permintaan inilah yang membuat IP-nya diblokir. */
  public bool $memblokir = false;

  /** Barisnya di Log Keamanan, bila sudah ditulis dan dinilai sebelum respons terkirim. */
  public ?Kunjungan $kunjungan = null;

  /** Kunci Penahan untuk login yang sedang dicoba; null bila aplikasinya sudah menahan sendiri. */
  public ?string $kunciTahan = null;

  /** Nama yang diketik di form login, bila aplikasinya mengumumkan percobaannya. */
  public ?string $namaLogin = null;

  /** @param  string|null  $negara  AlamatIp::negara() */
  public function __construct(public readonly string $ip, public readonly string $jaring, public readonly ?string $negara = null) {}

  public static function milik(Request $request): ?self
  {
    return $request->attributes->get(self::class);
  }

  /** Sandinya tidak pernah ikut ke sini. */
  public function loginGagal(?string $pengguna, bool $akunAda, ?string $aturan = null): void
  {
    $this->tandai('login_gagal', $aturan ?? ($akunAda ? self::SANDI_SALAH : 'Akun tidak ada'));
    [$this->pengguna, $this->akunAda] = [$pengguna, $akunAda];
  }

  public function loginBerhasil(string $pengguna, ?string $aturan = null): void
  {
    $this->tandai('login_berhasil', $aturan);
    $this->pengguna = $pengguna;
  }

  public function tandai(string $jenis, ?string $aturan = null, ?string $rincian = null): void
  {
    [$this->jenis, $this->aturan, $this->rincian] = [$jenis, $aturan, $rincian];
  }
}
