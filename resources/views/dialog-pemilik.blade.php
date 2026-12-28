{{-- Dibuka ikon di sebelah IP, dan "Cek pemilik IP" di halaman Blokir. Isinya diambil dari alamat pemilik-ip (dasbor.js). --}}
<dialog id="dialog-pemilik" aria-labelledby="tw-judul-pemilik">
  <div class="dialog-kepala"><h2 id="tw-judul-pemilik">Pemilik IP</h2><button type="button" class="polos" data-tutup aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></div>
  <div class="formulir">
    <dl class="yakin" role="status">
      @foreach (['ip' => 'Alamat IP', 'pemilik' => 'Pemilik', 'jaringan' => 'Jaringan', 'negara' => 'Negara', 'rentang' => 'Rentang IP'] as $isi => $nama)
        <div><dt>{{ $nama }}</dt><dd data-isi="{{ $isi }}"></dd></div>
      @endforeach
    </dl>
    <p class="redup kecil">Yang tercatat adalah penyedia jaringannya, misalnya operator seluler atau perusahaan server, bukan orang yang memakainya.</p>
  </div>
</dialog>
