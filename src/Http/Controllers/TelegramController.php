<?php

namespace Threatwatch\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rule;
use Threatwatch\Akun;
use Threatwatch\AlamatIp;
use Threatwatch\Notifikasi;
use Threatwatch\Telegram;

/** Halaman Notifikasi: menyimpan bot dan tujuannya, mengirim pesan percobaan, dan memutuskannya. */
final class TelegramController
{
  public function __construct(private Telegram $telegram, private Notifikasi $notifikasi) {}

  public function simpan(Request $request): RedirectResponse
  {
    $lama = $this->telegram->atur();
    $periksa = Validator::make($request->all(), [
      'token' => [$lama['token'] === '' ? 'required' : 'nullable', 'string', 'regex:~^\s*(' . Telegram::POLA_TOKEN . ')\s*$~'],
      'tujuan' => ['required', 'string', 'regex:~^\s*(' . Telegram::POLA_TUJUAN . ')\s*$~'],
      'jenis' => 'nullable|array',
      'jenis.*' => Rule::in(array_keys(Telegram::JENIS)),
    ], [
      'token.required' => 'Isi token bot dari @BotFather.',
      'token.regex' => 'Bentuk token botnya tidak benar. Contohnya 123456789:AAE… (salin seluruhnya dari @BotFather).',
      'tujuan.required' => 'Isi Chat ID tujuannya.',
      'tujuan.regex' => 'Bentuk Chat ID tidak benar. Contohnya -1001234567890, atau @namachannel untuk channel publik.',
    ]);
    if ($periksa->fails()) {
      return back()->withErrors($periksa)->withInput($request->only('tujuan', 'jenis')); // token tidak ikut disimpan di session
    }

    $baru = [
      'token' => trim((string) $request->input('token')) ?: $lama['token'],
      'tujuan' => trim((string) $request->input('tujuan')),
      'jenis' => array_values((array) $request->input('jenis')),
    ];
    $ganti = $baru['token'] !== $lama['token'] || $baru['tujuan'] !== $lama['tujuan'];
    if ($ganti) {
      $this->pamit($lama, 'Notifikasi dipindahkan', 'Mulai sekarang notifikasi situs ini dikirim ke tujuan lain.');
    }
    $this->telegram->simpan($baru);
    if (! $ganti) {
      return back()->with('threatwatch', 'Pilihan notifikasi disimpan.');
    }

    $this->notifikasi->mulaiUlang();

    return $this->hasil(Notifikasi::tersambung(), 'Tersambung. Pesan uji sudah masuk ke', 'Sudah disimpan, tetapi pesan ujinya gagal.');
  }

  public function uji(Request $request): RedirectResponse
  {
    $jenis = $request->validate(['jenis' => ['nullable', Rule::in(array_keys(Telegram::JENIS))]])['jenis'] ?? null;
    if (! $this->telegram->siap()) {
      return back()->withErrors(['token' => 'Simpan dulu token bot dan Chat ID-nya.']);
    }

    return $this->hasil(
      $jenis ? Notifikasi::contoh($jenis) : Notifikasi::tersambung(),
      $jenis ? 'Contoh "' . Telegram::JENIS[$jenis][0] . '" terkirim ke' : 'Pesan uji terkirim ke',
      'Belum terkirim.',
    );
  }

  public function putus(): RedirectResponse
  {
    $this->pamit($this->telegram->atur(), 'Notifikasi Telegram diputuskan', 'Situs ini tidak lagi mengirim notifikasi ke sini.');
    $this->telegram->simpan(null);
    $this->notifikasi->mulaiUlang();

    return back()->with('threatwatch', 'Telegram diputuskan. Token dan Chat ID-nya sudah dihapus.');
  }

  private function hasil(string $teks, string $baik, string $buruk): RedirectResponse
  {
    $hasil = $this->telegram->kirim($teks);
    $this->notifikasi->ingat($hasil);

    return $hasil['galat'] === null
      ? back()->with('threatwatch', "$baik {$hasil['nama']}.")
      : back()->withErrors(['tujuan' => "$buruk {$hasil['galat']}"]);
  }

  /** Kabar terakhir ke tujuan lama, supaya notifikasi tidak bisa dibelokkan atau dimatikan diam-diam. */
  private function pamit(array $lama, string $judul, string $isi): void
  {
    if ($lama['token'] !== '' && $lama['tujuan'] !== '' && in_array('pengaturan', $lama['jenis'], true)) {
      $this->telegram->kirim(Notifikasi::tulisPengaturan($judul, $isi, Akun::aktif()->username . ' dari ' . AlamatIp::dari(request())), $lama);
    }
  }
}
