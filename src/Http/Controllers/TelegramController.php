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
      'tujuan.required' => 'Isi link grup atau Chat ID tujuannya.',
      'tujuan.regex' => 'Bentuknya tidak benar. Tempel link satu pesan di grup itu, seperti https://t.me/c/1234567890/5, bukan link undangannya. Chat ID seperti -1001234567890 juga bisa.',
    ]);
    if ($periksa->fails()) {
      return back()->withErrors($periksa)->withInput($request->only('tujuan', 'jenis')); // token tidak ikut disimpan di session
    }

    $baru = [
      'token' => trim((string) $request->input('token')) ?: $lama['token'],
      'jenis' => array_values((array) $request->input('jenis')),
    ] + Telegram::baca((string) $request->input('tujuan'));
    if ($baru['tujuan'] === $lama['tujuan']) {
      $baru['topik'] ??= $lama['topik'];
    }
    $ganti = [$baru['token'], $baru['tujuan'], $baru['topik']] !== [$lama['token'], $lama['tujuan'], $lama['topik']];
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
      return back()->withErrors(['token' => 'Simpan dulu token bot dan tujuannya.']);
    }

    return $this->hasil(
      $jenis ? Notifikasi::contoh($jenis) : Notifikasi::tersambung(),
      $jenis ? 'Contoh "' . Telegram::JENIS[$jenis][0] . '" terkirim ke' : 'Pesan uji terkirim ke',
      'Belum terkirim.',
      in_array($jenis, Telegram::SENYAP, true),
    );
  }

  public function putus(): RedirectResponse
  {
    $this->pamit($this->telegram->atur(), 'Notifikasi Telegram diputuskan', 'Situs ini tidak lagi mengirim notifikasi ke sini.');
    $this->telegram->simpan(null);
    $this->notifikasi->mulaiUlang();

    return back()->with('threatwatch', 'Telegram diputuskan. Token dan tujuannya sudah dihapus.');
  }

  private function hasil(string $teks, string $baik, string $buruk, bool $senyap = false): RedirectResponse
  {
    $topik = $this->telegram->siapkanTopik();
    $hasil = $this->telegram->kirim($teks, senyap: $senyap);
    $this->notifikasi->ingat($hasil);

    return match (true) {
      $hasil['galat'] !== null => back()->withErrors(['tujuan' => "$buruk {$hasil['galat']}"]),
      $topik !== null => back()->withErrors(['tujuan' => "$baik {$hasil['nama']}. $topik"]),
      default => back()->with('threatwatch', "$baik {$hasil['nama']}."),
    };
  }

  /** Kabar terakhir ke tujuan lama, supaya notifikasi tidak bisa dibelokkan atau dimatikan diam-diam. */
  private function pamit(array $lama, string $judul, string $isi): void
  {
    if ($lama['token'] !== '' && $lama['tujuan'] !== '' && in_array('pengaturan', $lama['jenis'], true)) {
      $this->telegram->kirim(Notifikasi::tulisPengaturan($judul, $isi, Akun::aktif()->username . ' dari ' . AlamatIp::dari(request())), $lama);
    }
  }
}
