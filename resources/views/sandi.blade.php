{{-- Isian kata sandi dengan tombol tampilkan. $nama, $label, $otomatis (autocomplete), $baru (sandi baru: minimal 12). --}}
<div class="isian">
  <label class="nama" for="tw-{{ $nama }}">{{ $label }}</label>
  <span class="sandi">
    <input id="tw-{{ $nama }}" name="{{ $nama }}" type="password" autocomplete="{{ $otomatis }}" required @if ($baru ?? false) minlength="12" maxlength="72" @endif @if ($fokus ?? false) autofocus @endif @error($nama) aria-invalid="true" @enderror>
    <button type="button" class="polos" data-lihat aria-controls="tw-{{ $nama }}" aria-pressed="false" aria-label="Tampilkan {{ mb_strtolower($label) }}" title="Tampilkan">@include('threatwatch::ikon', ['nama' => 'mata'])@include('threatwatch::ikon', ['nama' => 'mata-tutup'])</button>
  </span>
  @isset($catatan)<small>{{ $catatan }}</small>@endisset
</div>
