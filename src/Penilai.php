<?php

namespace Threatwatch;

use Illuminate\Http\Request;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;

/**
 * Memutuskan apakah pengirim sebuah permintaan sudah pantas diblokir. Login gagal dinilai sebelum jawabannya dikirim, jadi
 * yang diblokir langsung melihat halaman penolakan; serangan dan 404 dinilai sesudahnya, supaya pengunjung tidak menunggu.
 */
final class Penilai
{
  public function __construct(
    private Pengaturan $aturan,
    private DaftarBlokir $daftar,
    private Penghitung $hitung,
    private BotResmi $bot,
  ) {}

  public function nilai(Request $request, Catatan $catatan, bool $sudahLogin): void
  {
    match ($catatan->jenis) {
      'serangan' => $this->serangan($request, $catatan),
      'tidak_ada' => $sudahLogin ? null : $this->tidakAda($request, $catatan),
      default => null,
    };
  }

  /**
   * Login yang baru saja gagal dan belum dicatat. Berlaku di kedua mode: yang dihitung kejadian pasti, bukan dugaan pola.
   *
   * @return bool IP-nya sekarang diblokir
   */
  public function loginGagal(Catatan $c): bool
  {
    if (! $c->akunAda && $this->terlarang((string) $c->pengguna)) {
      $nama = mb_strtolower(trim((string) $c->pengguna));

      return $this->daftar->blokir($c->ip, (int) $this->aturan->ambil('lama_blokir'), "Coba login nama terlarang: $nama", 'login') === null;
    }

    $batas = (int) $this->aturan->ambil('gagal_login');
    $kali = $this->sejam($c, 'login_gagal') + 1;

    return $batas > 0 && $kali >= $batas
      && $this->daftar->blokir($c->ip, (int) $this->aturan->ambil('lama_blokir_login'), "Salah sandi $kali kali dalam 1 jam", 'login') === null;
  }

  public function terlarang(string $nama): bool
  {
    $baku = fn ($n) => mb_strtolower(trim((string) $n));

    return $baku($nama) !== '' && in_array($baku($nama), array_map($baku, (array) $this->aturan->ambil('nama_terlarang')), true);
  }

  private function serangan(Request $request, Catatan $c): void
  {
    $batas = (int) $this->aturan->ambil('serangan');
    if ($batas > 0 && $this->sejam($c, 'serangan') >= $batas) {
      $this->putuskan($request, $c, (string) $c->aturan);
    }
  }

  private function tidakAda(Request $request, Catatan $c): void
  {
    $batas = (int) $this->aturan->ambil('banyak_404');
    if ($batas > 0 && $this->hitung->tambah('404', $c->jaring) >= $batas) {
      $this->putuskan($request, $c, 'Banyak 404, pemindai otomatis');
    }
  }

  private function putuskan(Request $request, Catatan $c, string $alasan): void
  {
    // Pemeriksaan DNS bisa makan waktu, jadi baru dilakukan di sini, saat memang akan memblokir.
    if ($this->bot->asli($c->ip, (string) $request->userAgent())) {
      return;
    }

    $this->aturan->melindungi()
      ? $this->daftar->blokir($c->ip, (int) $this->aturan->ambil('lama_blokir'), $alasan)
      : $this->daftar->usulkan($c->ip, $alasan);
  }

  /** Kejadian dalam 1 jam terakhir; yang terjadi sebelum blokirnya dilepas (atau usulannya diabaikan) tidak dihitung lagi. */
  private function sejam(Catatan $c, string $jenis): int
  {
    $dilepas = Blokir::where('jaring', $c->jaring)->max('dilepas_pada');

    return Kunjungan::where('jaring', $c->jaring)->where('jenis', $jenis)->where('waktu', '>=', now()->subHour())
      ->when($dilepas, fn ($q) => $q->where('waktu', '>', $dilepas))->count();
  }
}
