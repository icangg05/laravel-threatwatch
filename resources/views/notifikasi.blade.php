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
            <p class="redup kecil">@if ($siap && $keadaan['terkirim'])Terakhir terkirim ke {{ $keadaan['nama'] }}, {{ $waktu($keadaan['terkirim']) }}.@else Notifikasi dikirim lewat bot ke grup, channel, atau chat pribadi.@endif</p></div>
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
          <label class="isian"><span class="nama">Link grup atau Chat ID</span><input name="tujuan" required autocomplete="off" spellcheck="false" placeholder="https://t.me/c/1234567890/5" pattern="\s*({{ Telegram::POLA_TUJUAN }})\s*" title="Link satu pesan di grup itu, seperti https://t.me/c/1234567890/5, atau Chat ID seperti -1001234567890" value="{{ old('tujuan', $tujuan) }}" @error('tujuan') aria-invalid="true" @enderror>
            <small>Di grup bertopik, situs ini mendapat topiknya sendiri. Pesan uji dikirim saat disimpan.</small></label>
          @if ($siap)
            <div class="aksi lebar"><button type="button" data-dialog="dialog-putus">Putuskan</button><button form="tw-uji">@include('threatwatch::ikon', ['nama' => 'kirim']) Kirim pesan uji</button></div>
          @endif
        </div>
      </section>

      <section class="kartu">
        <div class="kartu-kepala"><div class="arti"><h2>Yang dikirim</h2><p class="redup kecil">Tombol Coba mengirim satu contoh ke Telegram.</p></div></div>
        <div class="daftar-pilihan">
          @foreach (Telegram::JENIS as $kunci => [$nama, $arti])
            <div><label><input type="checkbox" name="jenis[]" value="{{ $kunci }}" @checked(in_array($kunci, $pilihan, true))><b>{{ $nama }}</b><span>{{ $arti }}@if (in_array($kunci, Telegram::SENYAP, true)) Tanpa bunyi.@endif</span></label>
              <button class="mini" form="tw-uji" name="jenis" value="{{ $kunci }}" @disabled(! $siap) @if (! $siap) title="Simpan dulu token bot dan tujuannya" @endif aria-label="Coba kirim: {{ $nama }}">Coba</button></div>
          @endforeach
        </div>
      </section>
    </form>

    <section class="kartu">
      <div class="kartu-kepala"><h2>Cara menyiapkan</h2></div>
      <ol class="langkah">
        <li><b>Buat bot.</b> Di Telegram, buka <a href="https://t.me/BotFather" target="_blank" rel="noopener noreferrer">@BotFather</a>, kirim <code>/newbot</code>, lalu isi nama dan username-nya. Salin tokennya ke halaman ini.</li>
        <li><b>Buat grup privat</b> dan nyalakan <b>Topik</b> di pengaturan grupnya.</li>
        <li><b>Jadikan bot admin</b> di grup itu, dengan izin <b>Kelola topik</b>.</li>
        <li><b>Salin link grup.</b> Kirim satu pesan di grup, tekan pesannya, pilih Salin link, lalu tempel di halaman ini.</li>
        <li><b>Simpan.</b> Topik untuk situs ini dibuat sendiri, dan pesan uji langsung masuk ke sana.</li>
      </ol>
      <p class="redup kecil catatan">Situs lain memakai bot dan grup yang sama, dan masing-masing mendapat topiknya sendiri. Channel juga bisa, tetapi tidak punya topik. IP dan nama login yang dicoba ikut terkirim ke Telegram; sandi dan link login tidak pernah.</p>
    </section>
  </div>
  <form id="tw-uji" method="post" action="{{ route('threatwatch.notifikasi.uji') }}" hidden>@csrf</form>
@endsection

@section('dialog')
  <dialog id="dialog-putus" aria-labelledby="tw-judul-putus">
    <div class="dialog-kepala"><h2 id="tw-judul-putus">Putuskan Telegram?</h2><button type="button" class="polos" data-tutup aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></div>
    <form class="formulir" method="post" action="{{ route('threatwatch.notifikasi.putus') }}">
      @csrf
      <p class="redup">Token dan tujuannya dihapus dari situs ini, dan notifikasi berhenti dikirim. Kabar terakhir tetap dikirim ke sana.</p>
      <div class="aksi"><button type="button" data-tutup>Batal</button><button class="bahaya">Putuskan</button></div>
    </form>
  </dialog>
@endsection
