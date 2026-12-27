@php
  $semua = array_sum(array_column($aktivitas, 'semua'));
  $buruk = array_sum(array_column($aktivitas, 'buruk'));
  $puncak = max(1, ...array_column($aktivitas, 'semua'));
  $n = fn ($angka) => number_format($angka, 0, ',', '.');
@endphp
<a class="nadi" data-angka="nadi" href="{{ route('threatwatch.lalu-lintas') }}" aria-label="24 jam terakhir: {{ $n($semua) }} kejadian, {{ $n($buruk) }} mencurigakan">
  <span class="nadi-judul"><small @class(['denyut' => $langsung])>24 jam terakhir</small><b>{{ $n($semua) }}</b></span>
  <span class="nadi-grafik" aria-hidden="true">@foreach ($aktivitas as $i => $a)<span class="jam" style="--i:{{ $i }}"><i style="height:{{ $a['semua'] ? max(6, round($a['semua'] / $puncak * 100)) : 3 }}%"><s style="height:{{ $a['semua'] ? round($a['buruk'] / $a['semua'] * 100) : 0 }}%"></s></i><span class="balon"><b>{{ $a['jam'] }}</b>@if ($a['semua']){{ $n($a['semua']) }} kejadian<br><span>{{ $n($a['buruk']) }} mencurigakan</span>@else Tidak ada kejadian @endif</span></span>@endforeach</span>
  <small class="{{ $buruk ? 'ada' : '' }}">{{ $buruk ? "{$n($buruk)} mencurigakan" : 'Tidak ada yang mencurigakan' }}</small>
</a>
