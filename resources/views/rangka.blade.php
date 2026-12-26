@php($t = config('threatwatch.tampilan'))
<!DOCTYPE html>
<html lang="id">
<head>
  @include('threatwatch::kepala', ['judul' => $__env->yieldContent('judul')])
</head>
<body class="berpanel">
  <a class="lompat" href="#isi">Langsung ke isi</a>

  <header class="bilah">
    <button type="button" class="polos" data-buka-menu aria-expanded="false" aria-controls="sisi" aria-label="Buka menu">@include('threatwatch::ikon', ['nama' => 'menu'])</button>
    <b>Threatwatch</b>
  </header>

  <aside class="sisi" id="sisi">
    <div class="sisi-atas">
      <a class="merek" href="{{ route('threatwatch.ringkasan') }}">
        @if ($t['logo'])<img src="{{ $t['logo'] }}" alt="">@else<span class="merek-ikon">@include('threatwatch::ikon', ['nama' => 'perisai'])</span>@endif
        <span><b>Threatwatch</b><small>{{ $t['nama'] }}</small></span>
      </a>
      <button type="button" class="polos tutup-menu" data-tutup-menu aria-label="Tutup menu">@include('threatwatch::ikon', ['nama' => 'tutup'])</button>
    </div>

    <nav aria-label="Menu">
      @foreach (['ringkasan' => 'Ringkasan', 'lalu-lintas' => 'Lalu lintas', 'blokir' => 'Blokir', 'pengaturan' => 'Pengaturan'] as $rute => $nama)
        <a href="{{ route("threatwatch.$rute") }}" @if ($halaman === $rute) aria-current="page" @endif>@include('threatwatch::ikon', ['nama' => $rute]) {{ $nama }}
          @if ($rute === 'blokir' && $jumlahUsulan)<span class="lencana" aria-label="{{ $jumlahUsulan }} usulan">{{ $jumlahUsulan }}</span>@endif</a>
      @endforeach
    </nav>

    <div class="sisi-bawah">
      <button type="button" data-ganti-tema>@include('threatwatch::ikon', ['nama' => 'tema']) <span class="saat-terang">Mode gelap</span><span class="saat-gelap">Mode terang</span></button>
      <a href="{{ $t['kembali'] }}">@include('threatwatch::ikon', ['nama' => 'kembali']) Kembali ke aplikasi</a>
      <form method="post" action="{{ route('threatwatch.keluar') }}">@csrf<button>@include('threatwatch::ikon', ['nama' => 'keluar']) Keluar</button></form>
    </div>
  </aside>
  <div class="tirai" data-tutup-menu></div>

  <main class="isi" id="isi" tabindex="-1">
    @if (session('threatwatch'))
      <p class="kabar baik" role="status">{{ session('threatwatch') }}</p>
    @endif
    @if ($errors->any())
      <div class="kabar buruk" role="alert">@foreach ($errors->all() as $galat)<div>{{ $galat }}</div>@endforeach</div>
    @endif
    @yield('isi')
  </main>

  @include('threatwatch::dialog-blokir')
  <script>{!! \Threatwatch\Tampilan::berkas('js/dasbor.js') !!}</script>
</body>
</html>
