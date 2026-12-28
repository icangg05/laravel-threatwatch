{{-- Isian kata sandi dengan tombol tampilkan. $nama, $label, $otomatis (autocomplete), $baru (sandi baru: minimal 12). $konfirmasi: hanya
     untuk menyetujui sebuah tindakan. Bukan type=password, karena peramban menawarkan menyimpan apa pun yang dikirim dari sana. --}}
<div class="isian">
  <label class="nama" for="tw-{{ $nama }}">{{ $label }}</label>
  <span class="sandi">
    <input id="tw-{{ $nama }}" name="{{ $nama }}" @if ($konfirmasi ?? false) class="samar" type="text" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" @else type="password" autocomplete="{{ $otomatis }}" @endif required @if ($baru ?? false) minlength="12" maxlength="72" @endif @if ($fokus ?? false) autofocus @endif @error($nama) aria-invalid="true" @enderror>
    <button type="button" class="polos" data-lihat aria-controls="tw-{{ $nama }}" aria-pressed="false" aria-label="Tampilkan {{ mb_strtolower($label) }}" title="Tampilkan">@include('threatwatch::ikon', ['nama' => 'mata'])@include('threatwatch::ikon', ['nama' => 'mata-tutup'])</button>
  </span>
  @isset($catatan)<small>{{ $catatan }}</small>@endisset
</div>
