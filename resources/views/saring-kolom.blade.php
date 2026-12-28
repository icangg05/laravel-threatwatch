{{-- Saringan di kepala kolom Log Keamanan. $nama = isian di alamatnya, $pilihan = nilai => [tulisan, keterangan]. --}}
<label class="sembunyi" for="tw-saring-{{ $nama }}">Saring {{ $judul }}</label>
<select id="tw-saring-{{ $nama }}" name="{{ $nama }}" data-saring data-judul="{{ $judul }}" autocomplete="off"@isset($saring[$nama]) class="terpakai"@endisset>
  <option value="">Semua</option>
  @foreach ($pilihan as $nilai => [$tulisan, $keterangan])<option value="{{ $nilai }}" data-ket="{{ $keterangan }}" @selected(($saring[$nama] ?? '') == $nilai)>{{ $tulisan }}</option>@endforeach
</select>
