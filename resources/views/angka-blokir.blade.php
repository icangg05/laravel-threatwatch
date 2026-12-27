@php
  $angka = [
    ['blokir', 'merah', $aktif->count(), 'Sedang diblokir', 'Tidak bisa membuka situs'],
    ['kunci', 'abu', $aktif->whereNull('sampai')->count(), 'Permanen', 'Tanpa batas waktu'],
    ['perisai', 'hijau', $aktif->where('sumber', '!=', 'manual')->count(), 'Diblokir otomatis', 'Serangan atau gagal login'],
    ['usulan', 'kuning', $usulan->count(), 'Usulan menunggu', 'Belum diblokir, menunggu Anda'],
  ];
@endphp
<div class="strip" data-angka="blokir" data-daftar="{{ md5($aktif->concat($usulan)->pluck('id')->sort()->implode(',')) }}">
  @foreach ($angka as [$ikon, $warna, $jumlah, $nama, $arti])
    <div><span class="lambang {{ $warna }}">@include('threatwatch::ikon', ['nama' => $ikon])</span><b>{{ number_format($jumlah, 0, ',', '.') }}</b><span>{{ $nama }}</span><small class="redup">{{ $arti }}</small></div>
  @endforeach
</div>
