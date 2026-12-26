{{-- Dipakai dialog (Ringkasan, Lalu lintas) dan panel di halaman Blokir; tombol [data-blokir] mengisinya (dasbor.js). --}}
<form class="formulir" method="post" action="{{ route('threatwatch.blokir.simpan') }}" data-formulir-blokir @if ($yakin ?? false) data-yakin="Blokir IP ini?" data-tombol="Blokir" @endif data-pemilik-ip="{{ route('threatwatch.pemilik-ip') }}">
  @csrf
  <div class="isian">
    <label class="nama" for="tw-ip">Alamat IP</label>
    <input id="tw-ip" name="ip" value="{{ old('ip') }}" required autocomplete="off" spellcheck="false" placeholder="203.0.113.7" @error('ip') aria-invalid="true" @enderror>
    <p class="kecil"><button type="button" class="tautan" data-periksa>Cek pemilik IP</button> <span data-pemilik role="status"></span></p>
  </div>
  <div class="isian">
    <label class="nama" for="tw-alasan">Alasan</label>
    <select id="tw-alasan" name="alasan" required>
      @foreach ($pilihanAlasan as $a)<option>{{ $a }}</option>@endforeach
      <option value="">Tulis sendiri…</option>
    </select>
    <input name="alasan" maxlength="100" required hidden disabled aria-label="Tulis alasan" placeholder="Tulis alasannya" data-alasan-lain>
  </div>
  <div class="isian">
    <label class="nama" for="tw-lama">Lama blokir</label>
    <select id="tw-lama" name="lama" required>
      @foreach ($lama as $detik => $nama)<option value="{{ $detik }}" @selected($detik === 172800)>{{ $nama }}</option>@endforeach
    </select>
  </div>
  <div class="aksi">@if ($batal ?? false)<button type="button" data-tutup>Batal</button>@endif<button class="bahaya">@include('threatwatch::ikon', ['nama' => 'blokir']) Blokir</button></div>
</form>
