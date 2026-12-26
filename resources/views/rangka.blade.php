@php($t = config('threatwatch.tampilan'))
<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <meta name="csrf-token" content="{{ csrf_token() }}">
  <title>@yield('judul') · Threatwatch {{ $t['nama'] }}</title>
  <style>:root{--utama:{{ $t['warna'] }}}{!! \Threatwatch\Tampilan::berkas('css/dasbor.css') !!}</style>
</head>
<body>
  <header class="atas">
    <div class="lebar atas-isi">
      <a class="merek" href="{{ route('threatwatch.ringkasan') }}">
        @if ($t['logo'])<img src="{{ $t['logo'] }}" alt="">@endif
        <span><b>Threatwatch</b><small>{{ $t['nama'] }}</small></span>
      </a>
      <a class="kembali" href="{{ $t['kembali'] }}">Kembali</a>
    </div>
    <nav class="lebar menu" aria-label="Menu">
      @foreach (['ringkasan' => 'Ringkasan', 'lalu-lintas' => 'Lalu lintas', 'blokir' => 'Blokir', 'pengaturan' => 'Pengaturan'] as $rute => $nama)
        <a href="{{ route("threatwatch.$rute") }}" @if ($halaman === $rute) aria-current="page" @endif>{{ $nama }}</a>
      @endforeach
    </nav>
  </header>

  <main class="lebar isi">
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
