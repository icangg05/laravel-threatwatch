@extends('threatwatch::rangka')
@section('judul', 'Lalu lintas')
@php
  use Illuminate\Support\Arr;
  use Threatwatch\Models\Kunjungan;
  use Threatwatch\Tampilan;

  $alamat = fn (array $ganti = []) => route('threatwatch.lalu-lintas', array_filter($ganti + $saring));
  $hariKe = fn ($hari) => $hari->locale('id')->translatedFormat('j M Y');
  $namaTanggal = match (true) {
    ! $rentang => 'Semua tanggal',
    ! $rentang[0]->eq($rentang[1]) => $hariKe($rentang[0]) . ' – ' . $hariKe($rentang[1]),
    $rentang[0]->eq($hariIni) => 'Hari ini',
    $rentang[0]->eq($hariIni->subDay()) => 'Kemarin',
    default => $hariKe($rentang[0]),
  };
@endphp

@section('aksi')
  @if ($awal)
    <span class="denyut kecil" data-kabar role="status">Langsung</span><button data-jeda>Jeda</button>
  @elseif (! $kunjungan->onFirstPage())
    <a class="tombol" href="{{ $alamat() }}">Ke yang terbaru</a>
  @endif
@endsection

@section('isi')
  <nav class="saring" aria-label="Saring kejadian">
    @foreach (['' => 'Semua'] + Kunjungan::JENIS as $kunci => $nama)
      <a class="{{ $kunci ?: 'semua' }}" href="{{ $alamat(['jenis' => $kunci]) }}" @if (($saring['jenis'] ?? '') === $kunci) aria-current="true" @endif>@include('threatwatch::ikon', ['nama' => $kunci ? Kunjungan::IKON[$kunci] : 'daftar']){{ $nama }}</a>
    @endforeach
  </nav>

  <div class="alat">
    <form class="cari" role="search">
      @foreach (Arr::except($saring, 'cari') as $isian => $nilai)<input type="hidden" name="{{ $isian }}" value="{{ $nilai }}">@endforeach
      <span class="berikon">@include('threatwatch::ikon', ['nama' => 'cari'])<input type="search" name="cari" value="{{ $saring['cari'] ?? '' }}" placeholder="IP, alamat, atau pengguna" aria-label="Cari"></span>
      <button>Cari</button>
    </form>
    <button type="button" data-tanggal data-dari="{{ $rentang ? $rentang[0]->toDateString() : '' }}" data-sampai="{{ $rentang ? $rentang[1]->toDateString() : '' }}" data-hari-ini="{{ $hariIni->toDateString() }}" data-terlama="{{ $hariIni->subDays((int) config('threatwatch.simpan_hari'))->toDateString() }}" aria-haspopup="dialog" aria-expanded="false" aria-label="Tanggal: {{ $namaTanggal }}">@include('threatwatch::ikon', ['nama' => 'kalender']){{ $namaTanggal }}</button>
    {{-- Kembali ke awal: semua kejadian hari ini. --}}
    @if ($saring)<a class="tombol reset" href="{{ route('threatwatch.lalu-lintas') }}">@include('threatwatch::ikon', ['nama' => 'tutup'])Reset filter</a>@endif
    <div class="alat-kanan">
      @if ($kunjungan->isNotEmpty())
        <button type="button" data-menu="tw-unduh" aria-expanded="false">@include('threatwatch::ikon', ['nama' => 'unduh'])Unduh JSON</button>
        <div class="melayang menu" id="tw-unduh" popover>
          @foreach (['' => 'Semua catatan'] + array_combine(Threatwatch\Ekspor::PILIHAN, array_map(fn ($n) => "$n terbaru", Threatwatch\Ekspor::PILIHAN)) as $banyak => $nama)
            <a href="{{ route('threatwatch.lalu-lintas.unduh', array_filter($saring + ['banyak' => $banyak])) }}" data-banyak="{{ (int) $banyak }}"@if ((int) $banyak > $kunjungan->total()) hidden @endif>{{ $nama }}</a>
          @endforeach
          <form action="{{ route('threatwatch.lalu-lintas.unduh') }}">
            @foreach ($saring as $isian => $nilai)<input type="hidden" name="{{ $isian }}" value="{{ $nilai }}">@endforeach
            <label for="tw-banyak">Jumlah sendiri, maks. <span data-maks>{{ number_format($kunjungan->total(), 0, ',', '.') }}</span></label>
            <div><input id="tw-banyak" type="number" name="banyak" min="1" max="{{ $kunjungan->total() }}" required inputmode="numeric" autocomplete="off"><button class="utama">Unduh</button></div>
          </form>
        </div>
      @endif
      <button type="button" data-status="">@include('threatwatch::ikon', ['nama' => 'info'])Arti status</button>
      <button type="button" data-semua-rincian aria-pressed="false">@include('threatwatch::ikon', ['nama' => 'buka-semua'])<span>Buka semua</span></button>
    </div>
  </div>

  <section class="kartu">
    <table class="ramping kunjungan">
      <colgroup><col class="l-waktu"><col class="l-jenis"><col class="l-ip"><col><col class="l-status"><col class="l-agen"><col class="l-aksi"></colgroup>
      <thead><tr><th>Waktu</th><th>Kejadian</th><th>IP</th><th>Halaman</th><th class="s-saring">@include('threatwatch::saring-kolom', ['nama' => 'status', 'judul' => 'Status', 'pilihan' => $daftarStatus->mapWithKeys(fn ($kode) => [$kode => [$kode, Tampilan::status()[$kode][0] ?? '']])])</th><th>Peramban</th><th class="s-saring kanan">@include('threatwatch::saring-kolom', ['nama' => 'keadaan', 'judul' => 'Keadaan IP', 'pilihan' => $daftarKeadaan])</th></tr></thead>
      <tbody @if ($awal) data-langsung data-terakhir="{{ $kunjungan->first()?->id ?? 0 }}" data-batas="{{ $kunjungan->perPage() }}" @endif>
        @include('threatwatch::baris-kunjungan')
      </tbody>
    </table>
    @if ($kunjungan->isEmpty())
      <p class="kosong" data-kosong>@include('threatwatch::ikon', ['nama' => 'lalu-lintas'])<b>Tidak ada catatan</b>
        @if ($rentang)<span>Tidak ada yang cocok untuk {{ mb_strtolower($namaTanggal) }}. <a href="{{ $alamat(['tanggal' => 'semua']) }}">Lihat semua tanggal</a></span>@else Ganti saringan atau kata pencariannya.@endif</p>
    @endif
    @include('threatwatch::nomor-halaman', ['daftar' => $kunjungan])
  </section>

  <p class="redup kecil">Kunjungan biasa tidak dicatat.</p>
@endsection

@section('dialog')
  {{-- Ikon di sebelah IP; isinya diambil dari alamat pemilik-ip (dasbor.js). --}}
  <dialog id="dialog-pemilik" aria-labelledby="tw-judul-pemilik">
    <div class="dialog-kepala"><h2 id="tw-judul-pemilik">Pemilik IP</h2><button type="button" class="polos" data-tutup aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></div>
    <div class="formulir">
      <dl class="yakin" role="status">
        @foreach (['ip' => 'Alamat IP', 'pemilik' => 'Pemilik', 'jaringan' => 'Jaringan', 'negara' => 'Negara', 'rentang' => 'Rentang IP'] as $isi => $nama)
          <div><dt>{{ $nama }}</dt><dd data-isi="{{ $isi }}"></dd></div>
        @endforeach
      </dl>
      <p class="redup kecil">Yang tercatat adalah penyedia jaringannya, misalnya operator seluler atau perusahaan server, bukan orang yang memakainya.</p>
    </div>
  </dialog>
  <dialog class="lebar" id="dialog-status" aria-labelledby="tw-judul-status">
    <div class="dialog-kepala"><div><h2 id="tw-judul-status">Arti status code</h2><p class="redup kecil">Jawaban server untuk setiap permintaan</p></div><button type="button" class="polos" data-tutup aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></div>
    <div class="status-cari"><span class="berikon">@include('threatwatch::ikon', ['nama' => 'cari'])<input type="search" placeholder="Cari kode atau arti, mis. 404" aria-label="Cari status code" data-cari-status></span></div>
    <div class="status-daftar" tabindex="0" role="region" aria-label="Daftar status code">
      @foreach (collect(Tampilan::status())->groupBy(fn ($s, $kode) => intdiv($kode, 100), true) as $kelompok => $daftar)
        <section>
          <h3>{{ $kelompok }}xx <span>{{ [1 => 'Informasi', 2 => 'Berhasil', 3 => 'Dialihkan', 4 => 'Ditolak, masalah di permintaannya', 5 => 'Galat, masalah di server'][$kelompok] }}</span></h3>
          <dl>@foreach ($daftar as $kode => [$nama, $arti])<div data-kode="{{ $kode }}"><dt class="k{{ $kelompok }}">{{ $kode }}</dt><dd><b>{{ $nama }}</b>{{ $arti }}</dd></div>@endforeach</dl>
        </section>
      @endforeach
      <p class="kosong" data-status-kosong hidden>@include('threatwatch::ikon', ['nama' => 'cari'])<b>Tidak ditemukan</b>Coba angka atau kata lain.</p>
    </div>
  </dialog>
@endsection
