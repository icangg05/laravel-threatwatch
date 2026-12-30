@php($Kunjungan = \Threatwatch\Models\Kunjungan::class)
@foreach ($kunjungan as $k)
  <tr class="k-{{ $k->jenis }}" data-id="{{ $k->id }}">
    <td class="s-pilih">@isset($bisaDipilih[$k->jaring])<label><input type="checkbox" name="id[]" value="{{ $k->id }}" form="tw-massal-log" data-pilih="{{ \Threatwatch\AlamatIp::nama($k->ip) }}" autocomplete="off" aria-label="Pilih {{ \Threatwatch\AlamatIp::nama($k->ip) }}"></label>@endisset</td>
    <td class="s-waktu mono redup">{{ \Threatwatch\Tampilan::waktu($k->waktu) }}</td>
    <td class="s-jenis"><div class="satu"><span class="jenis {{ $k->jenis }}">@include('threatwatch::ikon', ['nama' => $Kunjungan::IKON[$k->jenis] ?? 'lalu-lintas']){{ $k->jenis === 'tidak_ada' ? '404' : $Kunjungan::JENIS[$k->jenis] ?? 'Kunjungan' }}</span>
      @if ($k->memblokir)<span class="pemicu" role="img" title="IP diblokir karena kejadian ini" aria-label="IP diblokir karena kejadian ini">@include('threatwatch::ikon', ['nama' => 'blokir'])</span>@endif
      @if ($k->pengguna !== null)<b class="tebakan">{{ $k->pengguna }}</b>@endif
      @if ($keterangan = $k->keterangan())<span class="redup">{{ $keterangan }}</span>@endif</div>
      @isset($riwayat[$k->jaring])<div class="lipat batas {{ isset($terblokir[$k->jaring]) ? 'berlaku' : 'redup' }}">{{ \Threatwatch\Tampilan::keadaan($riwayat[$k->jaring]) }}</div>@endisset
      @if ($k->memblokir)<div class="lipat redup">IP diblokir karena kejadian ini</div>@endif
      @if ($k->jenis === 'diblokir' && $k->aturan)<div class="lipat redup">Alasan blokir: {{ $k->aturan }}</div>@endif
      @if ($cuplikan = $k->cuplikan())<div class="lipat mono redup">{{ $cuplikan }}</div>@endif</td>
    <td class="s-ip">@include('threatwatch::alamat-ip', ['negara' => $k->negara, 'merah' => isset($terblokir[$k->jaring]), 'cek' => true])</td>
    <td class="s-halaman"><div class="satu mono" title="{{ $k->asal === null ? $k->alamat : "Form di $k->asal, dikirim ke $k->alamat" }}"><span class="metode">{{ $k->metode }}</span> @if ($k->asal !== null)<span class="redup">dari</span> {{ $k->asal }}</div><div class="lipat mono redup">ke {{ $k->alamat }}@else{{ $k->alamat }}@endif</div><div class="lipat redup">{{ $k->agen ?: 'Tanpa identitas peramban' }}</div></td>
    <td class="s-status"><button type="button" class="kode {{ $k->status >= 400 ? 'gagal' : '' }}" data-status="{{ $k->status }}" title="{{ \Threatwatch\Tampilan::status()[$k->status][0] ?? 'Status code' }}">{{ $k->status }}</button></td>
    <td class="s-agen redup"><div class="satu" title="{{ $k->agen }}">{{ $k->peramban() }}</div></td>
    <td class="s-aksi"><div class="aksi">@include('threatwatch::tombol-blokir', ['alasan' => $k->alasanBlokir()])<button type="button" class="polos buka-rincian" data-rincian aria-expanded="false" aria-label="Rincian">@include('threatwatch::ikon', ['nama' => 'rincian'])</button></div></td>
  </tr>
@endforeach
