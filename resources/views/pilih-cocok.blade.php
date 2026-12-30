{{-- "Pilih semua N IP" di Log Keamanan, bila yang cocok dengan saringannya lebih banyak daripada yang ada di halaman ini. $cocok: jumlah IP dan nomor catatan terbarunya. --}}
@php($maks = \Threatwatch\Http\Controllers\DasborController::MAKS_MASSAL)
@if ($cocok && $cocok->jumlah > $diHalaman)
  <input type="hidden" name="terbaru" value="{{ $cocok->terbaru }}">
  <button type="button" class="tautan" data-cocok="{{ min($cocok->jumlah, $maks) }}" data-sebutan="{{ $saring ? 'Semua yang cocok dengan saringan' : 'Semua yang tercatat hari ini' }}{{ $cocok->jumlah > $maks ? ", $maks yang terbaru" : '' }}" hidden>{{ $cocok->jumlah > $maks ? "Pilih $maks IP terbaru" : "Pilih semua {$cocok->jumlah} IP" }}</button>
@endif
