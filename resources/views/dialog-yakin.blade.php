{{-- Konfirmasi untuk formulir [data-yakin]: isinya dari atribut data-nya, atau dari isian formulirnya (dasbor.js). $baris: kunci => nama. --}}
<dialog id="dialog-yakin" role="alertdialog" aria-labelledby="tw-judul-yakin" aria-describedby="tw-isi-yakin">
  <div class="dialog-kepala"><h2 id="tw-judul-yakin"></h2><button type="button" class="polos" data-tutup aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></div>
  <div class="formulir" id="tw-isi-yakin">
    <dl class="yakin">
      @foreach ($baris as $kunci => $nama)<div><dt>{{ $nama }}</dt><dd @if ($loop->first) class="mono" @endif data-isi="{{ $kunci }}"></dd></div>@endforeach
    </dl>
    <p class="redup" data-isi="catatan"></p>
    <div class="aksi"><button type="button" data-tutup autofocus>Batal</button><button type="button" data-ya></button></div>
  </div>
</dialog>
