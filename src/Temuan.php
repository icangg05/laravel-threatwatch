<?php

namespace Threatwatch;

/** Pola serangan yang ditemukan Detektor. */
final class Temuan
{
  public function __construct(
    public readonly string $kunci,
    public readonly string $label,
    public readonly string $cuplikan,
    /** Baru dihitung serangan bila halamannya memang tidak ada (mis. /wp-login.php di situs yang bukan WordPress). */
    public readonly bool $bilaTidakAda = false,
    /** Link terlarang: IP-nya diblokir sejak percobaan pertama. */
    public bool $langsung = false,
  ) {}

  /** Dikenali dari isi kirimannya. Pengunjung biasa bisa menulis yang mirip tanpa sengaja, jadi tidak sepasti alamat atau alatnya. */
  public function dariIsi(): bool
  {
    return in_array($this->kunci, ['sqli', 'xss', 'lfi', 'rce', 'unggahan'], true);
  }
}
