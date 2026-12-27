@php
  $t = config('threatwatch.tampilan');
  $semua = array_sum(array_column($aktivitas, 'semua'));
  $buruk = array_sum(array_column($aktivitas, 'buruk'));
  $puncak = max(1, ...array_column($aktivitas, 'semua'));
  $n = fn ($angka) => number_format($angka, 0, ',', '.');
@endphp
<!DOCTYPE html>
<html lang="id">
<head>
  @include('threatwatch::kepala', ['judul' => $__env->yieldContent('judul')])
</head>
<body class="berpanel">
  <a class="lompat" href="#isi">Langsung ke isi</a>

  <header class="bilah">
    <button type="button" class="polos" data-buka-menu aria-expanded="false" aria-controls="sisi" aria-label="Buka menu">@include('threatwatch::ikon', ['nama' => 'menu'])</button>
    <img src="{{ $t['logo'] ?: \Threatwatch\Tampilan::logo() }}" alt=""><b>Threatwatch</b>
  </header>

  <aside class="sisi" id="sisi">
    <div class="sisi-atas">
      <a class="merek" href="{{ route('threatwatch.ringkasan') }}">
        <img src="{{ $t['logo'] ?: \Threatwatch\Tampilan::logo() }}" alt="">
        <span><b>Threatwatch</b><small>{{ $t['nama'] }}</small></span>
      </a>
      <button type="button" class="polos tutup-menu" data-tutup-menu aria-label="Tutup menu">@include('threatwatch::ikon', ['nama' => 'tutup'])</button>
    </div>

    <a class="nadi" href="{{ route('threatwatch.lalu-lintas') }}" aria-label="24 jam terakhir: {{ $n($semua) }} kejadian, {{ $n($buruk) }} mencurigakan">
      <span class="nadi-judul"><small>24 jam terakhir</small><b>{{ $n($semua) }}</b></span>
      <span class="nadi-grafik" aria-hidden="true">@foreach ($aktivitas as $i => $a)<span class="jam" style="--i:{{ $i }}"><i style="height:{{ $a['semua'] ? max(6, round($a['semua'] / $puncak * 100)) : 3 }}%"><s style="height:{{ $a['semua'] ? round($a['buruk'] / $a['semua'] * 100) : 0 }}%"></s></i><span class="balon"><b>{{ $a['jam'] }}</b>@if ($a['semua']){{ $n($a['semua']) }} kejadian<br><span>{{ $n($a['buruk']) }} mencurigakan</span>@else Tidak ada kejadian @endif</span></span>@endforeach</span>
      <small class="{{ $buruk ? 'ada' : '' }}">{{ $buruk ? "{$n($buruk)} mencurigakan" : 'Tidak ada yang mencurigakan' }}</small>
    </a>

    <nav aria-label="Menu">
      @foreach (['ringkasan' => 'Ringkasan', 'lalu-lintas' => 'Lalu lintas', 'blokir' => 'Blokir', 'pemeriksaan' => 'Pemeriksaan', 'notifikasi' => 'Notifikasi', 'pengaturan' => 'Pengaturan'] as $rute => $nama)
        <a class="m-{{ $rute }}" href="{{ route("threatwatch.$rute") }}" @if ($halaman === $rute) aria-current="page" @endif><span class="petak">@include('threatwatch::ikon', ['nama' => $rute])</span>{{ $nama }}
          @if ($rute === 'blokir')<span class="jumlah">@if ($jumlahUsulan)<span class="lencana" title="{{ $jumlahUsulan }} usulan menunggu">{{ $jumlahUsulan }}<span class="sembunyi"> usulan</span></span>@endif{{ $jumlahAktif ?: '' }}</span>@elseif ($rute === 'pemeriksaan' && $jumlahTemuan)<span class="jumlah"><span class="lencana" title="{{ $jumlahTemuan }} temuan perlu ditangani">{{ $jumlahTemuan }}<span class="sembunyi"> temuan</span></span></span>@endif</a>
      @endforeach
    </nav>

    <div class="sisi-bawah">
      <a class="mode-kini {{ $mode }}" href="{{ route('threatwatch.pengaturan') }}"><i></i><span><b>Mode {{ $mode }}</b><small>{{ $mode === 'pantau' ? 'Serangan hanya dicatat' : 'Serangan langsung ditolak' }}</small></span></a>
      <button type="button" class="akun" popovertarget="tw-akun"><span class="inisial">{{ mb_strtoupper(mb_substr($pengguna, 0, 1)) }}</span><span class="satu">{{ $pengguna }}</span>@include('threatwatch::ikon', ['nama' => 'pilih'])</button>
      <div class="menu-akun" id="tw-akun" popover>
        <a href="{{ url('/') }}">@include('threatwatch::ikon', ['nama' => 'kembali']) Kembali ke aplikasi</a>
        <form method="post" action="{{ route('threatwatch.keluar') }}">@csrf<button>@include('threatwatch::ikon', ['nama' => 'keluar']) Keluar</button></form>
      </div>
    </div>
  </aside>
  <div class="tirai" data-tutup-menu></div>

  <main class="isi hal-{{ $halaman }}" id="isi" tabindex="-1">
    <header class="kepala">
      <h1>@yield('judul')</h1>
      <div class="aksi">@yield('aksi')@include('threatwatch::tombol-tema')</div>
    </header>
    <div class="badan">@yield('isi')</div>
  </main>

  @include('threatwatch::toast')
  @if (in_array($halaman, ['ringkasan', 'lalu-lintas'], true))
    <dialog id="dialog-blokir" aria-labelledby="tw-judul-dialog">
      <div class="dialog-kepala"><h2 id="tw-judul-dialog">Blokir IP</h2><button type="button" class="polos" data-tutup aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></div>
      @include('threatwatch::formulir-blokir', ['batal' => true])
    </dialog>
  @endif
  @yield('dialog')
  <script>{!! \Threatwatch\Tampilan::berkas('js/bersama.js') !!};{!! \Threatwatch\Tampilan::berkas('js/isian.js') !!};{!! \Threatwatch\Tampilan::berkas('js/dasbor.js') !!}</script>
</body>
</html>
