@if (isset($terblokir[$k->jaring]))
  <span class="cap diblokir">Diblokir</span>
@elseif ($k->jaring === $jaringAnda)
  <span class="cap">Anda</span>
@else
  {{-- "Blokir lagi": pernah diblokir, dan sekarang sudah dilepas atau habis masanya. --}}
  <button class="mini" data-blokir="{{ $k->ip }}" data-alasan="{{ $alasan }}" @isset($riwayat[$k->jaring]) title="{{ \Threatwatch\Tampilan::keadaan($riwayat[$k->jaring]) }}" @endisset>{{ isset($riwayat[$k->jaring]) ? 'Blokir lagi' : 'Blokir' }}</button>
@endif
