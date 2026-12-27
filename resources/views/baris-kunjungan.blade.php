@php($Kunjungan = \Threatwatch\Models\Kunjungan::class)
@foreach ($kunjungan as $k)
  <tr class="k-{{ $k->jenis }} {{ request()->has('sejak') ? 'baru' : '' }}">
    <td class="s-waktu mono redup">{{ \Threatwatch\Tampilan::waktu($k->waktu) }}</td>
    <td class="s-jenis"><div class="satu"><span class="jenis {{ $k->jenis }}">@include('threatwatch::ikon', ['nama' => $Kunjungan::IKON[$k->jenis] ?? 'lalu-lintas']){{ $Kunjungan::JENIS[$k->jenis] ?? 'Kunjungan' }}</span>
      @if ($k->pengguna !== null)<b class="tebakan">{{ $k->pengguna }}</b>@endif
      @if ($k->aturan)<span class="redup">{{ $k->aturan }}</span>@endif</div>
      @isset($riwayat[$k->jaring])<div class="lipat batas {{ isset($terblokir[$k->jaring]) ? 'berlaku' : 'redup' }}">{{ \Threatwatch\Tampilan::keadaan($riwayat[$k->jaring]) }}</div>@endisset
      @if ($cuplikan = $k->cuplikan())<div class="lipat mono redup">{{ $cuplikan }}</div>@endif</td>
    <td class="s-ip">@include('threatwatch::alamat-ip', ['negara' => $k->negara, 'merah' => isset($terblokir[$k->jaring]), 'cek' => true])</td>
    <td class="s-halaman"><div class="satu mono" title="{{ $k->asal === null ? $k->alamat : "Form di $k->asal, dikirim ke $k->alamat" }}"><span class="metode">{{ $k->metode }}</span> @if ($k->asal !== null)<span class="redup">dari</span> {{ $k->asal }}</div><div class="lipat mono redup">ke {{ $k->alamat }}@else{{ $k->alamat }}@endif</div><div class="lipat redup">{{ $k->agen ?: 'Tanpa identitas peramban' }}</div></td>
    <td class="s-status"><button type="button" class="kode {{ $k->status >= 400 ? 'gagal' : '' }}" data-status="{{ $k->status }}" title="{{ \Threatwatch\Tampilan::status()[$k->status][0] ?? 'Status code' }}">{{ $k->status }}</button></td>
    <td class="s-agen redup"><div class="satu" title="{{ $k->agen }}">{{ $k->peramban() }}</div></td>
    <td class="s-aksi"><div class="aksi">@include('threatwatch::tombol-blokir', ['alasan' => $k->jenis === 'login_gagal' ? 'Tebak password login' : $k->aturan])<button type="button" class="polos buka-rincian" data-rincian aria-expanded="false" aria-label="Rincian">@include('threatwatch::ikon', ['nama' => 'rincian'])</button></div></td>
  </tr>
@endforeach
