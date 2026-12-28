{{-- $daftar: LengthAwarePaginator, $satuan: nama barisnya (catatan). "Menampilkan 26–50 dari 445 catatan  [‹] [2] [›]  Halaman [ 2 ] dari 18"; kolomnya bisa diketik lalu Enter. --}}
@php($n = fn ($angka) => number_format((int) $angka, 0, ',', '.'))
@if ($daftar->total())
  <nav class="nomor" aria-label="Halaman daftar" data-nomor>
    <p>Menampilkan <b>{{ $n($daftar->firstItem()) }}–{{ $n($daftar->lastItem()) }}</b> dari <b>{{ $n($daftar->total()) }}</b> {{ $satuan ?? 'catatan' }}</p>
    @if ($daftar->hasPages())
      <div>
        @foreach ([['mundur', $daftar->previousPageUrl(), 'Halaman sebelumnya', 'prev'], null, ['maju', $daftar->nextPageUrl(), 'Halaman berikutnya', 'next']] as $tombol)
          @if (! $tombol)
            <span class="sini" aria-current="page">{{ $n($daftar->currentPage()) }}</span>
          @else
            <a class="tombol" @if ($tombol[1]) href="{{ $tombol[1] }}" rel="{{ $tombol[3] }}" @else role="link" aria-disabled="true" @endif aria-label="{{ $tombol[2] }}">@include('threatwatch::ikon', ['nama' => $tombol[0]])</a>
          @endif
        @endforeach
        <label>Halaman <input type="number" inputmode="numeric" min="1" max="{{ $daftar->lastPage() }}" value="{{ $daftar->currentPage() }}" data-lompat="{{ $daftar->url(987654321) }}"></label>
        <span>dari <b>{{ $n($daftar->lastPage()) }}</b></span>
      </div>
    @endif
  </nav>
@endif
