{{-- Tombol jenis kejadian di Log Keamanan. $jumlah: jenis => banyaknya menurut saringan yang lain (tanggal, status, keadaan IP, pencarian). --}}
@php
  use Threatwatch\Models\Kunjungan;

  $n = fn ($angka) => number_format((int) $angka, 0, ',', '.');
@endphp
<nav class="saring" aria-label="Saring kejadian" data-bagian="jenis">
  @foreach (['' => 'Semua'] + Kunjungan::JENIS as $kunci => $nama)
    <a class="{{ $kunci ?: 'semua' }}" href="{{ route('threatwatch.lalu-lintas', array_filter(['jenis' => $kunci] + $saring)) }}" @if (($saring['jenis'] ?? '') === $kunci) aria-current="true" @endif>@include('threatwatch::ikon', ['nama' => $kunci ? Kunjungan::IKON[$kunci] : 'daftar']){{ $nama }} <small>{{ $n($kunci ? $jumlah[$kunci] ?? 0 : $jumlah->sum()) }}</small></a>
  @endforeach
</nav>
