{{-- Toast: hasil sebuah tindakan (session "threatwatch") dan galat isian. Bertumpuk di atas tengah, lihat bersama.js. --}}
@php
  $toast = array_merge(
    session('threatwatch') ? [['baik', 'Berhasil', session('threatwatch')]] : [],
    array_map(fn ($galat) => ['buruk', 'Belum berhasil', $galat], array_values(array_unique($errors->all()))),
  );
@endphp
<ol class="toasts" data-toasts aria-label="Pemberitahuan">
  @foreach ($toast as [$jenis, $judul, $isi])
    <li class="toast {{ $jenis }}" role="{{ $jenis === 'baik' ? 'status' : 'alert' }}"><span class="toast-ikon">@include('threatwatch::ikon', ['nama' => $jenis === 'baik' ? 'centang' : 'seru'])</span><div><b>{{ $judul }}</b><p>{{ $isi }}</p></div><button type="button" class="polos" data-tutup-toast aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></li>
  @endforeach
  <template><li class="toast buruk" role="alert"><span class="toast-ikon">@include('threatwatch::ikon', ['nama' => 'seru'])</span><div><b></b><p></p></div><button type="button" class="polos" data-tutup-toast aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></li></template>
</ol>
