<?php

namespace Threatwatch;

use Illuminate\Http\Request;
use Threatwatch\Models\Kunjungan;

/** Memutuskan apakah pengirim sebuah permintaan sudah pantas diblokir. Dijalankan setelah respons terkirim. */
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
      'login_gagal' => $this->loginGagal($catatan),
      'serangan' => $this->serangan($request, $catatan),
      'tidak_ada' => $sudahLogin ? null : $this->tidakAda($request, $catatan),
      default => null,
    };
  }

  /** Berlaku di kedua mode: yang dihitung kejadian pasti, bukan dugaan pola. */
  private function loginGagal(Catatan $c): void
  {
    $nama = mb_strtolower(trim((string) $c->pengguna));
    $terlarang = array_map(fn ($n) => mb_strtolower(trim((string) $n)), (array) $this->aturan->ambil('nama_terlarang'));

    if ($nama !== '' && ! $c->akunAda && in_array($nama, $terlarang, true)) {
      $this->daftar->blokir($c->ip, (int) $this->aturan->ambil('lama_blokir'), "Coba login nama terlarang: $nama", 'login');

      return;
    }

    $batas = (int) $this->aturan->ambil('gagal_login');
    if ($batas > 0 && ($kali = $this->sejam($c, 'login_gagal')) >= $batas) {
      $this->daftar->blokir($c->ip, (int) $this->aturan->ambil('lama_blokir_login'), "Salah sandi $kali kali dalam 1 jam", 'login');
    }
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

  private function sejam(Catatan $c, string $jenis): int
  {
    return Kunjungan::where('jaring', $c->jaring)->where('jenis', $jenis)->where('waktu', '>=', now()->subHour())->count();
  }
}
