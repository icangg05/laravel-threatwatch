@php($t = config('threatwatch.tampilan'))
<!DOCTYPE html>
<html lang="id">
<head>
  @include('threatwatch::kepala', ['judul' => 'Masuk'])
</head>
<body class="halaman-masuk">
  <div class="masuk-merek">
    <div class="merek">
      @if ($t['logo'])<img src="{{ $t['logo'] }}" alt="">@else<span class="merek-ikon">@include('threatwatch::ikon', ['nama' => 'perisai'])</span>@endif
      <span><b>Threatwatch</b><small>{{ $t['nama'] }}</small></span>
    </div>
    <p>Pantauan serangan dan pemblokiran IP</p>
    <span class="masuk-perisai">@include('threatwatch::ikon', ['nama' => 'perisai'])</span>
  </div>

  <main class="masuk-isi">
    <form method="post" action="{{ route('threatwatch.masuk.kirim') }}">
      @csrf
      <h1>Masuk</h1>
      <p class="redup">Akun ini khusus dasbor keamanan, berbeda dengan akun aplikasi.</p>
      @unless ($adaAkun)
        <p class="kabar ingat">Akunnya belum dibuat. Jalankan <code>php artisan threatwatch:install</code> di server.</p>
      @endunless
      @if ($errors->any())
        <p class="kabar buruk" role="alert">{{ $errors->first() }}</p>
      @endif
      <label class="isian">Username
        <input name="username" value="{{ old('username') }}" autocomplete="username" autocapitalize="none" spellcheck="false" required @if (! old('username')) autofocus @endif>
      </label>
      <div class="isian">
        <label for="tw-sandi">Kata sandi</label>
        <span class="sandi"><input id="tw-sandi" name="password" type="password" autocomplete="current-password" required @if (old('username')) autofocus @endif><button type="button" class="kecil-tombol" data-lihat aria-controls="tw-sandi" aria-pressed="false">Lihat</button></span>
      </div>
      <button class="utama">Masuk</button>
      <p class="masuk-kaki"><a href="{{ $t['kembali'] }}">Kembali ke aplikasi</a><button type="button" class="polos" data-ganti-tema aria-label="Ganti mode terang atau gelap">@include('threatwatch::ikon', ['nama' => 'tema'])</button></p>
    </form>
  </main>
  <script>
    document.querySelector('[data-ganti-tema]').onclick = () => threatwatchTema.ganti()
    document.querySelector('[data-lihat]').onclick = (e) => {
      const i = document.getElementById('tw-sandi'), lihat = i.type === 'password'
      i.type = lihat ? 'text' : 'password'
      e.target.textContent = lihat ? 'Sembunyikan' : 'Lihat'
      e.target.setAttribute('aria-pressed', lihat)
    }
  </script>
</body>
</html>
