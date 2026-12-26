@extends('threatwatch::rangka')
@section('judul', 'Notifikasi')
@php
  use Threatwatch\Tampilan;
  use Threatwatch\Telegram;
  $waktu = fn (?int $t) => $t ? Tampilan::waktu(now()->setTimestamp($t)) : null;
  $pilihan = old('tujuan') === null ? $jenis : (array) old('jenis', []);
  [$warna, $tulisan] = match (true) {
    ! $siap => ['', 'Belum diatur'],
    $keadaan['galat'] !== null => ['merah', 'Gagal terkirim'],
    default => ['hijau', 'Tersambung'],
  };
@endphp

@section('aksi')
  <span class="redup kecil"><i class="bintang">*</i> wajib diisi</span><button class="utama" form="tw-telegram">Simpan</button>
@endsection

@section('isi')
  <div class="tata-atur">
    <form id="tw-telegram" method="post" action="{{ route('threatwatch.notifikasi.simpan') }}">
      @csrf
      <section class="kartu">
        <div class="kartu-kepala">
          <div class="arti"><h2>Telegram</h2>
            <p class="redup kecil">@if ($siap && $keadaan['terkirim'])Terakhir terkirim ke {{ $keadaan['nama'] }}, {{ $waktu($keadaan['terkirim']) }}.@else Notifikasi dikirim lewat bot ke channel, grup, atau chat pribadi.@endif</p></div>
          <span class="tanda {{ $warna }}">{{ $tulisan }}</span>
        </div>
        <div class="kartu-isi isian-dua">
          @if ($siap && $keadaan['galat'])<p class="kabar lebar">{{ $keadaan['galat'] }}</p>@endif
          <div class="isian"><label class="nama" for="tw-token">Token bot</label>
            <span class="sandi">
              <input id="tw-token" name="token" type="password" autocomplete="new-password" spellcheck="false" pattern="\s*({{ Telegram::POLA_TOKEN }})\s*" title="Salin seluruh token dari @BotFather, contohnya 123456789:AAE…" @if ($akhirToken) placeholder="Tersimpan (…{{ $akhirToken }})" @else required @endif @error('token') aria-invalid="true" @enderror>
              <button type="button" class="polos" data-lihat aria-controls="tw-token" aria-pressed="false" aria-label="Tampilkan token bot" title="Tampilkan">@include('threatwatch::ikon', ['nama' => 'mata'])@include('threatwatch::ikon', ['nama' => 'mata-tutup'])</button>
            </span>
            <small>{{ $akhirToken ? 'Kosongkan bila tidak diganti.' : 'Dari @BotFather. Disimpan terenkripsi.' }}</small></div>
          <label class="isian"><span class="nama">Chat ID</span><input name="tujuan" required autocomplete="off" spellcheck="false" placeholder="-1001234567890" pattern="\s*({{ Telegram::POLA_TUJUAN }})\s*" title="Angka, contohnya -1001234567890, atau @namachannel" value="{{ old('tujuan', $tujuan) }}" @error('tujuan') aria-invalid="true" @enderror>
            <small>Channel diawali -100. Pesan uji dikirim otomatis saat disimpan.</small></label>
          @if ($siap)
            <div class="aksi lebar"><button type="button" data-dialog="dialog-putus">Putuskan</button><button form="tw-uji">@include('threatwatch::ikon', ['nama' => 'kirim']) Kirim pesan uji</button></div>
          @endif
        </div>
      </section>

      <section class="kartu">
        <div class="kartu-kepala"><div class="arti"><h2>Yang dikirim</h2><p class="redup kecil">Tombol Coba mengirim satu contoh ke Telegram.</p></div></div>
        <div class="daftar-pilihan">
          @foreach (Telegram::JENIS as $kunci => [$nama, $arti])
            <div><label><input type="checkbox" name="jenis[]" value="{{ $kunci }}" @checked(in_array($kunci, $pilihan, true))><b>{{ $nama }}</b><span>{{ $arti }}</span></label>
              <button class="mini" form="tw-uji" name="jenis" value="{{ $kunci }}" @disabled(! $siap) @if (! $siap) title="Simpan dulu token bot dan Chat ID" @endif aria-label="Coba kirim: {{ $nama }}">Coba</button></div>
          @endforeach
        </div>
      </section>
    </form>

    <section class="kartu">
      <div class="kartu-kepala"><h2>Cara menyiapkan</h2></div>
      <ol class="langkah">
        <li><b>Buat bot.</b> Di Telegram, buka <a href="https://t.me/BotFather" target="_blank" rel="noopener noreferrer">@BotFather</a>, kirim <code>/newbot</code>, lalu isi nama dan username-nya. Salin tokennya ke halaman ini.</li>
        <li><b>Buat channel privat.</b> Tambahkan bot tadi sebagai admin dengan izin memposting pesan.</li>
        <li><b>Kirim satu pesan</b> apa saja di channel itu, supaya channelnya terbaca oleh bot.</li>
        <li><b>Lihat Chat ID.</b> Buka <code>https://api.telegram.org/<wbr>bot123456789:AAE…<wbr>/getUpdates</code> di peramban. Kata <code>bot</code> tetap ditulis, langsung diikuti token Anda. Chat ID-nya angka setelah <code>"chat":{"id":</code>, diawali -100. Bila hasilnya <code>"result":[]</code>, ulangi langkah 3 lalu muat ulang.</li>
        <li><b>Simpan.</b> Pesan uji langsung masuk ke channel.</li>
      </ol>
      <p class="redup kecil catatan">Untuk chat pribadi, buka chat bot, tekan Mulai, lalu lakukan langkah 4. IP dan nama login yang dicoba ikut terkirim ke Telegram; sandi dan link login tidak pernah.</p>
    </section>
  </div>
  <form id="tw-uji" method="post" action="{{ route('threatwatch.notifikasi.uji') }}" hidden>@csrf</form>
@endsection

@section('dialog')
  <dialog id="dialog-putus" aria-labelledby="tw-judul-putus">
    <div class="dialog-kepala"><h2 id="tw-judul-putus">Putuskan Telegram?</h2><button type="button" class="polos" data-tutup aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></div>
    <form class="formulir" method="post" action="{{ route('threatwatch.notifikasi.putus') }}">
      @csrf
      <p class="redup">Token dan Chat ID-nya dihapus dari situs ini, dan notifikasi berhenti dikirim. Kabar terakhir tetap dikirim ke sana.</p>
      <div class="aksi"><button type="button" data-tutup>Batal</button><button class="bahaya">Putuskan</button></div>
    </form>
  </dialog>
@endsection
