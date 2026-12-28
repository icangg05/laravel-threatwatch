@php
  $t = config('threatwatch.tampilan');
@endphp
<!DOCTYPE html>
<html lang="id">
<head>
  @include('threatwatch::kepala', ['judul' => $__env->yieldContent('judul')])
</head>
<body class="berpanel" data-versi="{{ \Threatwatch\Threatwatch::VERSI }}">
  <a class="lompat" href="#isi">Langsung ke isi</a>

  <header class="bilah">
    <button type="button" class="polos" data-buka-menu aria-expanded="false" aria-controls="sisi" aria-label="Buka menu">@include('threatwatch::ikon', ['nama' => 'menu'])</button>
    <a href="{{ route('threatwatch.ringkasan') }}" title="Ke Ringkasan"><img src="{{ $t['logo'] ?: \Threatwatch\Tampilan::logo() }}" alt=""><b>Threatwatch</b></a>
  </header>

  <aside class="sisi" id="sisi" @if ($langsung) data-angka-langsung="{{ route('threatwatch.angka', ['halaman' => $halaman]) }}" @endif>
    <div class="sisi-atas">
      <a class="merek" href="{{ route('threatwatch.ringkasan') }}">
        <img src="{{ $t['logo'] ?: \Threatwatch\Tampilan::logo() }}" alt="">
        <span><b>Threatwatch</b><small>{{ $t['nama'] }}</small></span>
      </a>
      <button type="button" class="polos tutup-menu" data-tutup-menu aria-label="Tutup menu">@include('threatwatch::ikon', ['nama' => 'tutup'])</button>
    </div>

    @include('threatwatch::nadi')

    <nav aria-label="Menu">
      @foreach (['ringkasan' => 'Ringkasan', 'lalu-lintas' => 'Lalu lintas', 'blokir' => 'Blokir', 'pemeriksaan' => 'Pemeriksaan', 'notifikasi' => 'Notifikasi', 'pengaturan' => 'Pengaturan'] as $rute => $nama)
        <a class="m-{{ $rute }}" href="{{ route("threatwatch.$rute") }}" @if ($halaman === $rute) aria-current="page" @endif><span class="petak">@include('threatwatch::ikon', ['nama' => $rute])</span>{{ $nama }}
          @include('threatwatch::jumlah-menu')</a>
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
  <script>{!! \Threatwatch\Tampilan::berkas('js/bersama.js') !!};{!! \Threatwatch\Tampilan::berkas('js/dasbor.js') !!};{!! \Threatwatch\Tampilan::berkas('js/isian.js') !!}</script>
</body>
</html>
