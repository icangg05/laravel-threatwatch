@extends('threatwatch::rangka')
@section('judul', 'Pengaturan')
@php
  $isi = fn ($k) => old($k, is_array($a[$k]) ? implode("\n", $a[$k]) : $a[$k]);
  $pilihLama = array_filter($lama, fn ($d) => $d > 0, ARRAY_FILTER_USE_KEY);
@endphp

@section('isi')
  <h1>Pengaturan</h1>
  <form method="post" action="{{ route('threatwatch.pengaturan.simpan') }}" style="display:grid;gap:20px">
    @csrf
    <section class="kartu">
      <h2>Mode</h2>
      <div class="mode">
        <label><input type="radio" name="mode" value="pantau" @checked($isi('mode') === 'pantau')><b>Pantau</b><span>Serangan dicatat dan diusulkan untuk diblokir. Pakai seminggu pertama, untuk melihat apakah ada pengunjung biasa yang salah terdeteksi.</span></label>
        <label><input type="radio" name="mode" value="lindungi" @checked($isi('mode') === 'lindungi')><b>Lindungi</b><span>Permintaan yang menyerang langsung ditolak, dan IP yang mengulanginya diblokir.</span></label>
      </div>
    </section>

    <section class="kartu">
      <h2>Login</h2>
      <div class="isian-dua">
        <label class="isian">Salah sandi dalam 1 jam <input type="number" name="gagal_login" min="3" max="100" required value="{{ $isi('gagal_login') }}"><small>Setelah sekian kali, IP-nya diblokir di seluruh situs.</small></label>
        <label class="isian">Lama blokir <select name="lama_blokir_login">@foreach ($pilihLama as $d => $n)<option value="{{ $d }}" @selected((int) $isi('lama_blokir_login') === $d)>{{ $n }}</option>@endforeach</select></label>
        <label class="isian" style="grid-column:1/-1">Nama terlarang <textarea name="nama_terlarang" spellcheck="false">{{ $isi('nama_terlarang') }}</textarea><small>Satu nama per baris. Mencoba login dengan nama ini langsung diblokir, kecuali memang ada akun yang memakainya.</small></label>
      </div>
    </section>

    <section class="kartu">
      <h2>Serangan</h2>
      <div class="isian-dua">
        <label class="isian">Serangan dalam 1 jam <input type="number" name="serangan" min="1" max="100" required value="{{ $isi('serangan') }}"><small>Setelah sekian kali, IP-nya diblokir.</small></label>
        <label class="isian">Lama blokir <select name="lama_blokir">@foreach ($pilihLama as $d => $n)<option value="{{ $d }}" @selected((int) $isi('lama_blokir') === $d)>{{ $n }}</option>@endforeach</select><small>Berlaku juga untuk nama terlarang dan banyak 404.</small></label>
        <label class="isian">Halaman 404 dalam 1 menit <input type="number" name="banyak_404" min="10" max="1000" required value="{{ $isi('banyak_404') }}"><small>Tanda pemindai yang menebak-nebak alamat.</small></label>
        <label class="isian">Permintaan per menit <input type="number" name="permintaan_per_menit" min="60" max="10000" required value="{{ $isi('permintaan_per_menit') }}"><small>Lebih dari ini ditahan sampai menit berikutnya, tidak diblokir.</small></label>
      </div>
    </section>

    <section class="kartu">
      <h2>Daftar putih</h2>
      <label class="isian"><span class="sembunyi">Daftar putih</span><textarea name="daftar_putih" spellcheck="false" placeholder="203.0.113.7&#10;198.51.100.0/24">{{ $isi('daftar_putih') }}</textarea><small>Satu IP atau rentang per baris. Tidak diperiksa dan tidak pernah diblokir. Isi hanya IP tetap milik kantor, bukan IP internet rumah yang berganti-ganti.</small></label>
    </section>

    <div><button class="utama">Simpan</button></div>
  </form>

  <form class="kartu" id="sandi" method="post" action="{{ route('threatwatch.sandi') }}">
    @csrf
    <h2>Sandi dasbor</h2>
    <div class="isian-dua">
      <input type="hidden" name="username" value="{{ \Threatwatch\Akun::aktif()->username }}" autocomplete="username">
      <label class="isian" style="grid-column:1/-1">Sandi sekarang <input type="password" name="sandi_sekarang" autocomplete="current-password" required></label>
      <label class="isian">Sandi baru <input type="password" name="sandi_baru" autocomplete="new-password" minlength="12" maxlength="72" required><small>Minimal 12 karakter.</small></label>
      <label class="isian">Ulangi sandi baru <input type="password" name="sandi_baru_confirmation" autocomplete="new-password" minlength="12" maxlength="72" required></label>
      <div><button>Ganti sandi</button></div>
    </div>
  </form>
@endsection
