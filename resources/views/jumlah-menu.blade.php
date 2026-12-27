@if ($rute === 'blokir')
<span class="jumlah" data-angka="menu-blokir">@if ($jumlahUsulan)<span class="lencana" title="{{ $jumlahUsulan }} usulan menunggu">{{ $jumlahUsulan }}<span class="sembunyi"> usulan</span></span>@endif{{ $jumlahAktif ?: '' }}</span>
@elseif ($rute === 'pemeriksaan')
<span class="jumlah" data-angka="menu-pemeriksaan">@if ($jumlahTemuan)<span class="lencana" title="{{ $jumlahTemuan }} temuan perlu ditangani">{{ $jumlahTemuan }}<span class="sembunyi"> temuan</span></span>@endif</span>
@endif
