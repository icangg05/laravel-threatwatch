@if (isset($terblokir[$k->jaring]))
  <span class="cap">Diblokir</span>
@elseif ($k->jaring === $jaringAnda)
  <span class="cap">Anda</span>
@else
  <button class="kecil-tombol" data-blokir="{{ $k->ip }}" data-alasan="{{ $alasan }}">Blokir</button>
@endif
