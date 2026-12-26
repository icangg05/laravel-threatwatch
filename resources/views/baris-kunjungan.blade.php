@foreach ($kunjungan as $k)
  <tr class="{{ request()->has('sejak') ? 'baru' : '' }}">
    <td class="rapat angka redup kecil">{{ \Threatwatch\Tampilan::waktu($k->waktu) }}</td>
    <td><a class="ip" href="{{ route('threatwatch.lalu-lintas', ['cari' => $k->ip]) }}">{{ $k->ip }}</a> <span class="redup kecil">{{ $k->negara }}</span></td>
    <td>@if ($k->jenis)<span class="cap {{ $k->jenis }}">{{ \Threatwatch\Models\Kunjungan::JENIS[$k->jenis] ?? $k->jenis }}</span>@endif</td>
    <td class="penuh patah"><span class="redup kecil">{{ $k->metode }} {{ $k->status }}</span> {{ $k->alamat }}
      @if ($keterangan = $k->keterangan())<div class="kecil redup">{{ $keterangan }}</div>@endif</td>
    <td class="redup kecil">{{ $k->peramban() }}</td>
    <td class="kanan dorong">@include('threatwatch::tombol-blokir', ['alasan' => $k->jenis === 'login_gagal' ? 'Tebak password login' : $k->aturan])</td>
  </tr>
@endforeach
