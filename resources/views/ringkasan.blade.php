@extends('threatwatch::rangka')
@section('judul', 'Ringkasan')
@php
  use Threatwatch\Tampilan;

  $ini = $hari->last();
  $tertinggi = max(4, $hari->max(fn ($h) => max($h['serangan'], $h['login_gagal'])));
  $langkah = (int) collect([1, 2, 5])->crossJoin([1, 10, 100, 1000, 10000])->map(fn ($p) => $p[0] * $p[1])->sort()->first(fn ($l) => $l * 4 >= $tertinggi, 50000);
  $atas = $langkah * 4;
@endphp

@section('isi')
  <div class="kepala">
    <h1>Ringkasan</h1>
    <span class="cap {{ $mode }}">Mode {{ $mode }}</span>
  </div>

  @if ($sandiAwal)
    <p class="kabar ingat">Kata sandi dasbor masih sandi awal dari pemasangan. <a href="{{ route('threatwatch.pengaturan') }}#sandi">Ganti sandi</a></p>
  @endif
  @if ($mode === 'pantau')
    <p class="kabar ingat">Mode pantau: serangan dicatat, tetapi belum diblokir. Salah sandi berulang dan blokir manual sudah berlaku.
      @if ($usulan->isNotEmpty())<a href="{{ route('threatwatch.blokir') }}">Lihat {{ $usulan->count() }} usulan blokir</a>@else<a href="{{ route('threatwatch.pengaturan') }}">Ubah mode</a>@endif</p>
  @endif
  @unless ($bisaDitulis)
    <p class="kabar buruk">Folder <code>storage/framework/threatwatch</code> tidak bisa ditulis, jadi tidak ada IP yang bisa diblokir. Samakan pemilik folder itu dengan pengguna server web.</p>
  @endunless
  @unless ($htaccess)
    <p class="kabar ingat">Blok Threatwatch belum ada di <code>.htaccess</code>. IP yang diblokir masih bisa membuka halaman yang dikirim langsung oleh Apache, misalnya halaman cache.</p>
  @endunless

  <div class="ubin">
    <a href="{{ route('threatwatch.lalu-lintas', ['jenis' => 'serangan']) }}"><b class="angka">{{ number_format($ini['serangan'], 0, ',', '.') }}</b><span>Serangan hari ini</span></a>
    <a href="{{ route('threatwatch.lalu-lintas', ['jenis' => 'login_gagal']) }}"><b class="angka">{{ number_format($ini['login_gagal'], 0, ',', '.') }}</b><span>Login gagal hari ini</span></a>
    <a href="{{ route('threatwatch.blokir') }}"><b class="angka">{{ number_format($jumlahBlokir, 0, ',', '.') }}</b><span>IP sedang diblokir</span></a>
    <a href="{{ route('threatwatch.lalu-lintas') }}"><b class="angka">{{ number_format($kunjungan, 0, ',', '.') }}</b><span>Permintaan 24 jam terakhir</span></a>
  </div>

  <div class="dua">
    <section class="kartu">
      <h2>7 hari terakhir</h2>
      <div>
        <div class="legenda"><span><i class="s1"></i>Serangan</span><span><i class="s2"></i>Login gagal</span></div>
        <div class="grafik" role="group" aria-label="Serangan dan login gagal per hari">
          <div class="sumbu" aria-hidden="true">@for ($i = 0; $i <= 4; $i++)<span style="bottom:{{ $i * 25 }}%">{{ number_format($i * $langkah, 0, ',', '.') }}</span>@endfor</div>
          <div class="bidang">
            @for ($i = 1; $i <= 4; $i++)<hr style="bottom:{{ $i * 25 }}%">@endfor
            @foreach ($hari as $h)
              @php($nama = $h['tanggal']->locale('id')->translatedFormat('l, j F'))
              <div class="hari" tabindex="0" aria-label="{{ $nama }}: {{ $h['serangan'] }} serangan, {{ $h['login_gagal'] }} login gagal">
                <div class="batang s1" style="height:{{ round($h['serangan'] / $atas * 100, 2) }}%"></div>
                <div class="batang s2" style="height:{{ round($h['login_gagal'] / $atas * 100, 2) }}%"></div>
                <div class="balon" aria-hidden="true"><b>{{ $nama }}</b>{{ $h['serangan'] }} serangan<br>{{ $h['login_gagal'] }} login gagal</div>
              </div>
            @endforeach
          </div>
          <div class="tanggal" aria-hidden="true">@foreach ($hari as $h)<span>{{ $h['tanggal']->format('j') }}<span class="lega"> {{ $h['tanggal']->locale('id')->translatedFormat('M') }}</span></span>@endforeach</div>
        </div>
        <details class="tabel">
          <summary class="kecil">Lihat sebagai tabel</summary>
          <table class="angka">
            <thead><tr><th>Tanggal</th><th class="kanan">Serangan</th><th class="kanan">Login gagal</th></tr></thead>
            <tbody>@foreach ($hari->reverse() as $h)<tr><td>{{ $h['tanggal']->locale('id')->translatedFormat('l, j F') }}</td><td class="kanan">{{ $h['serangan'] }}</td><td class="kanan">{{ $h['login_gagal'] }}</td></tr>@endforeach</tbody>
          </table>
        </details>
      </div>
    </section>

    <section class="kartu">
      <h2>IP paling sering menyerang, 7 hari</h2>
      @if ($teratas->isEmpty())
        <p class="kosong">Belum ada.</p>
      @else
        <table class="tumpuk">
          <thead><tr><th>IP</th><th class="kanan">Kali</th><th></th></tr></thead>
          <tbody>
            @foreach ($teratas as $k)
              <tr>
                <td class="utama-baris"><a class="ip" href="{{ route('threatwatch.lalu-lintas', ['cari' => $k->ip]) }}">{{ $k->ip }}</a> <span class="redup kecil">{{ $k->negara }}</span><div class="redup kecil">Terakhir {{ Tampilan::waktu($k->waktu) }}</div></td>
                <td class="kanan angka dorong">{{ number_format($k->n, 0, ',', '.') }}<span class="sempit"> kali</span></td>
                <td class="kanan">@include('threatwatch::tombol-blokir', ['alasan' => null])</td>
              </tr>
            @endforeach
          </tbody>
        </table>
      @endif
    </section>
  </div>

  <p class="redup kecil">IP Anda: <span class="ip">{{ $ipAnda }}</span></p>
@endsection
