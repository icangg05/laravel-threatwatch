@php($t = config('threatwatch.tampilan'))
<!DOCTYPE html>
<html lang="id">
<head>
  @include('threatwatch::kepala', ['judul' => 'Masuk'])
</head>
<body class="halaman-masuk">
  {{-- Garis detak: garis redupnya diam, lalu bagian terangnya menyapu dari kiri ke kanan bersama sebuah titik. --}}
  <svg class="detak" viewBox="0 0 1600 300" preserveAspectRatio="xMidYMid slice" fill="none" aria-hidden="true">
    <defs>
      <path id="tw-tenang" d="M0 190 84 190 96 174 110 212 121 190 222 190 236 164 252 214 264 190 318 190M402 190 486 190 498 174 512 210 522 190 612 190 626 166 642 212 654 190 752 190M838 190 948 190 960 172 974 212 985 190 1090 190 1104 160 1122 216 1134 190 1230 190 1242 174 1256 210 1266 190 1350 190 1366 150 1386 222 1400 190 1500 190 1512 176 1524 206 1534 190 1600 190"/>
      <path id="tw-lonjak" d="M318 190 336 44 362 262 384 96 402 190M752 190 772 60 800 258 822 104 838 190"/>
      <linearGradient id="tw-ekor"><stop stop-color="#fff" stop-opacity="0"/><stop offset="1" stop-color="#fff"/></linearGradient>
      <radialGradient id="tw-sinar"><stop stop-color="#fff"/><stop offset=".22" stop-color="#fff" stop-opacity=".85"/><stop offset=".3" stop-color="#9fd0ff" stop-opacity=".4"/><stop offset="1" stop-color="#9fd0ff" stop-opacity="0"/></radialGradient>
      <mask id="tw-sapu" maskUnits="userSpaceOnUse" x="0" y="0" width="1600" height="300"><rect x="-550" width="550" height="300" fill="url(#tw-ekor)"><animateTransform attributeName="transform" type="translate" from="0" to="2150" dur="7s" repeatCount="indefinite"/></rect></mask>
    </defs>
    <g class="detak-diam"><use href="#tw-tenang"/><use href="#tw-lonjak"/></g>
    <g class="detak-gerak"><g mask="url(#tw-sapu)"><use href="#tw-tenang"/><use href="#tw-lonjak" class="lonjak"/></g>
      <circle r="17" fill="url(#tw-sinar)"><animateMotion dur="7s" repeatCount="indefinite" calcMode="linear" path="M0 190 84 190 96 174 110 212 121 190 222 190 236 164 252 214 264 190 318 190 336 44 362 262 384 96 402 190 486 190 498 174 512 210 522 190 612 190 626 166 642 212 654 190 752 190 772 60 800 258 822 104 838 190 948 190 960 172 974 212 985 190 1090 190 1104 160 1122 216 1134 190 1230 190 1242 174 1256 210 1266 190 1350 190 1366 150 1386 222 1400 190 1500 190 1512 176 1524 206 1534 190 1600 190 2150 190" keyPoints="0;0.0226;0.028;0.0389;0.0455;0.0727;0.0806;0.0948;0.102;0.1165;0.1561;0.2152;0.2603;0.286;0.3087;0.314;0.3244;0.3305;0.3547;0.3622;0.3753;0.382;0.4084;0.4438;0.4976;0.5395;0.563;0.5926;0.5985;0.6099;0.6165;0.6447;0.6537;0.6695;0.6772;0.703;0.7084;0.7188;0.7248;0.7474;0.759;0.7791;0.7885;0.8155;0.8204;0.8291;0.8342;0.852;1" keyTimes="0;0.0391;0.0447;0.0512;0.0563;0.1033;0.1098;0.1172;0.1228;0.1479;0.1563;0.1684;0.1786;0.187;0.226;0.2316;0.2381;0.2428;0.2847;0.2912;0.2986;0.3042;0.3498;0.3591;0.3721;0.3823;0.3898;0.4409;0.4465;0.453;0.4581;0.507;0.5135;0.5219;0.5274;0.5721;0.5777;0.5842;0.5888;0.6279;0.6353;0.6447;0.6512;0.6977;0.7033;0.7088;0.7135;0.7442;1"/></circle></g>
  </svg>

  <main>
    <div class="merek">
      <img src="{{ $t['logo'] ?: \Threatwatch\Tampilan::logo() }}" alt="">
      <span><b>Threatwatch</b><small>{{ $t['nama'] }}</small></span>
    </div>
    <form class="kartu" method="post" action="{{ url()->current() }}">
      @csrf
      <div><h1>Masuk ke dasbor</h1><p class="redup">Akun ini khusus dasbor keamanan, berbeda dengan akun aplikasi.</p></div>
      <div class="isian"><label class="nama" for="tw-username">Username</label>
        <input id="tw-username" name="username" value="{{ old('username') }}" autocomplete="username" autocapitalize="none" spellcheck="false" required @error('username') aria-invalid="true" @enderror @if (! old('username')) autofocus @endif>
      </div>
      @include('threatwatch::sandi', ['nama' => 'password', 'label' => 'Kata sandi', 'otomatis' => 'current-password', 'fokus' => (bool) old('username')])
      <label class="ingat-saya"><input type="checkbox" name="ingat" value="1" @checked(old('ingat'))>Ingat saya selama {{ \Threatwatch\Ingatan::tulisan() }}</label>
      <button class="utama">Masuk</button>
    </form>
    <p class="masuk-kaki"><a href="{{ url('/') }}">@include('threatwatch::ikon', ['nama' => 'kembali'])Kembali ke aplikasi</a>@include('threatwatch::tombol-tema')</p>
  </main>
  @include('threatwatch::toast')
  <script>{!! \Threatwatch\Tampilan::berkas('js/bersama.js') !!}</script>
</body>
</html>
