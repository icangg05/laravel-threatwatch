@extends('threatwatch::rangka')
@section('judul', 'Lalu lintas')

@section('isi')
  <div class="kepala">
    <h1>Lalu lintas</h1>
    @if ($awal)
      <div class="aksi" style="align-items:center"><span class="redup kecil" data-kabar role="status">Menyegar sendiri</span><button class="kecil-tombol" data-jeda>Jeda</button></div>
    @else
      <a class="tombol kecil-tombol" href="{{ route('threatwatch.lalu-lintas', array_filter(['jenis' => $jenis, 'cari' => $cari])) }}">Ke yang terbaru</a>
    @endif
  </div>

  <div class="kepala">
    <nav class="saring" aria-label="Saring">
      @foreach (['' => 'Semua'] + \Threatwatch\Models\Kunjungan::JENIS as $kunci => $nama)
        <a href="{{ route('threatwatch.lalu-lintas', array_filter(['jenis' => $kunci, 'cari' => $cari])) }}" @if ((string) $jenis === (string) $kunci) aria-current="true" @endif>{{ $nama }}</a>
      @endforeach
    </nav>
    <form class="cari" role="search">
      @if ($jenis)<input type="hidden" name="jenis" value="{{ $jenis }}">@endif
      <input type="search" name="cari" value="{{ $cari }}" placeholder="IP, alamat, atau pengguna" aria-label="Cari">
      <button>Cari</button>
    </form>
  </div>

  <section class="kartu">
    <table class="tumpuk">
      <thead><tr><th>Waktu</th><th>IP</th><th>Kejadian</th><th>Alamat</th><th>Peramban</th><th></th></tr></thead>
      <tbody @if ($awal) data-langsung data-terakhir="{{ $kunjungan->first()?->id ?? 0 }}" @endif>
        @include('threatwatch::baris-kunjungan')
      </tbody>
    </table>
    @if ($kunjungan->isEmpty())<p class="kosong" data-kosong>Tidak ada yang cocok.</p>@endif
  </section>

  @if ($masihAda)
    <p><a class="tombol" href="{{ route('threatwatch.lalu-lintas', array_filter(['jenis' => $jenis, 'cari' => $cari, 'sebelum' => $kunjungan->last()->id])) }}">Lebih lama</a></p>
  @endif
  <p class="redup kecil">Halaman yang dikirim langsung oleh server web atau Cloudflare dari cache tidak lewat Laravel, jadi tidak tercatat di sini.</p>
@endsection
