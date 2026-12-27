@extends('threatwatch::rangka')
@section('judul', 'Blokir')
@php
  use Threatwatch\Tampilan;
  // IPv6 diblokir satu jaringan; di rinciannya terlihat IP yang menyebabkannya.
  $rincianIp = fn ($b) => array_filter([$b->nama() === $b->ip ? null : "IP: {$b->ip}", Tampilan::negara($negara[$b->jaring] ?? null)]);
  $sumber = fn ($b) => ['otomatis' => 'Otomatis', 'login' => 'Otomatis, login', 'manual' => 'Oleh ' . ($b->oleh ?? 'admin')][$b->sumber] ?? $b->sumber;
  $angka = [
    ['blokir', 'merah', $aktif->count(), 'Sedang diblokir', 'Tidak bisa membuka situs'],
    ['kunci', 'abu', $aktif->whereNull('sampai')->count(), 'Permanen', 'Tanpa batas waktu'],
    ['perisai', 'hijau', $aktif->where('sumber', '!=', 'manual')->count(), 'Diblokir otomatis', 'Serangan atau gagal login'],
    ['usulan', 'kuning', $usulan->count(), 'Usulan menunggu', 'Belum diblokir, menunggu Anda'],
  ];
  $saring = [
    '' => ['daftar', 'Semua', $aktif->count()],
    'otomatis' => ['peringatan', 'Serangan', $aktif->where('sumber', 'otomatis')->count()],
    'login' => ['kunci', 'Login', $aktif->where('sumber', 'login')->count()],
    'manual' => ['orang', 'Manual', $aktif->where('sumber', 'manual')->count()],
    'permanen' => ['blokir', 'Permanen', $aktif->whereNull('sampai')->count()],
  ];
@endphp

@section('isi')
  <div class="strip">
    @foreach ($angka as [$ikon, $warna, $jumlah, $nama, $arti])
      <div><span class="lambang {{ $warna }}">@include('threatwatch::ikon', ['nama' => $ikon])</span><b>{{ number_format($jumlah, 0, ',', '.') }}</b><span>{{ $nama }}</span><small class="redup">{{ $arti }}</small></div>
    @endforeach
  </div>

  <div class="tata-blokir">
    <div class="daftar-blokir">
      @if ($usulan->isNotEmpty())
        <section class="kartu usulan">
          <div class="kartu-kepala"><div class="arti"><h2>Usulan <span class="hitung">{{ $usulan->count() }}</span></h2><p class="redup kecil">Sudah melewati batas di Pengaturan, tetapi belum diblokir. Pilih Blokir, atau Abaikan bila bukan penyerang.</p></div>
            @if ($usulan->count() > 1)<button type="button" class="mini" data-semua-rincian aria-pressed="false">@include('threatwatch::ikon', ['nama' => 'buka-semua'])<span>Buka semua</span></button>@endif
          </div>
          <div class="gulir" tabindex="0" role="region" aria-label="Usulan blokir">
            <table class="ramping">
              <colgroup><col class="l-pilih"><col class="l-ip"><col><col class="l-tanggal"><col class="l-dua"></colgroup>
              <thead><tr><th class="s-pilih"><label><input type="checkbox" data-pilih-semua autocomplete="off"><span>Pilih semua</span></label></th><th>IP</th><th>Alasan</th><th>Waktu</th><th><span class="sembunyi">Tindakan</span></th></tr></thead>
              <tbody>
                @foreach ($usulan as $b)
                  <tr>
                    <td class="s-pilih"><label><input type="checkbox" name="id[]" value="{{ $b->id }}" form="tw-massal-usulan" data-pilih="{{ $b->nama() }}" autocomplete="off" aria-label="Pilih {{ $b->nama() }}"></label></td>
                    <td class="s-ip">@include('threatwatch::alamat-ip', ['k' => $b, 'negara' => $negara[$b->jaring] ?? null, 'merah' => false, 'tulis' => $b->nama(), 'cek' => true])@foreach ($rincianIp($b) as $isi)<div class="lipat redup">{{ $isi }}</div>@endforeach</td>
                    <td class="s-halaman"><div class="satu" title="{{ $b->alasan }}">{{ $b->alasan }}</div></td>
                    <td class="s-waktu mono redup">{{ Tampilan::waktu($b->dibuat_pada) }}</td>
                    <td class="s-aksi"><div class="aksi">
                      <form method="post" action="{{ route('threatwatch.blokir.lepas', $b->id) }}" data-yakin="Abaikan usulan ini?" data-tombol="Abaikan" data-warna="utama" data-catatan="IP ini tetap bisa membuka situs. Bila melewati batas lagi, usulannya muncul kembali." data-ip="{{ $b->nama() }}" data-alasan="{{ $b->alasan }}">@csrf<button class="mini">Abaikan</button></form>
                      <button class="mini bahaya" data-blokir="{{ $b->ip }}" data-alasan="{{ $b->alasan }}">Blokir</button>
                      <button type="button" class="polos buka-rincian" data-rincian aria-expanded="false" aria-label="Rincian">@include('threatwatch::ikon', ['nama' => 'rincian'])</button>
                    </div></td>
                  </tr>
                @endforeach
              </tbody>
            </table>
          </div>
          {{-- Bilah tindakan massal: muncul setelah ada yang dicentang. :n diisi jumlahnya (dasbor.js). --}}
          <form class="massal" id="tw-massal-usulan" method="post" action="{{ route('threatwatch.blokir.massal') }}" data-massal hidden>
            @csrf
            <span><b data-jumlah></b> dipilih <button type="button" class="tautan" data-batal-pilih>Batal</button></span>
            <div class="aksi">
              <label class="sembunyi" for="tw-massal-lama">Lama blokir</label>
              <select id="tw-massal-lama" name="lama">@foreach ($lama as $detik => $nama)<option value="{{ $detik }}" @selected($detik === 172800)>{{ $nama }}</option>@endforeach</select>
              <button class="mini" name="tindakan" value="abaikan" data-judul="Abaikan :n usulan?" data-tombol="Abaikan" data-warna="utama" data-lama="" data-catatan="Semuanya tetap bisa membuka situs. Yang melewati batas lagi akan diusulkan kembali.">Abaikan</button>
              <button class="mini bahaya" name="tindakan" value="blokir" data-judul="Blokir :n IP?" data-tombol="Blokir" data-catatan="Seluruh situs tertutup bagi IP tersebut. Anda bisa melepasnya kapan saja.">Blokir</button>
            </div>
          </form>
        </section>
      @endif

      <section class="kartu aktif">
        <div class="kartu-kepala"><div class="arti"><h2>Sedang diblokir <span class="hitung">{{ $aktif->count() }}</span></h2><p class="redup kecil">Tidak bisa membuka situs sampai waktunya habis atau Anda lepas.</p></div>
          @if ($aktif->isNotEmpty())<span class="berikon cari-blokir">@include('threatwatch::ikon', ['nama' => 'cari'])<input type="search" data-cari-blokir placeholder="Cari IP atau alasan" aria-label="Cari di daftar blokir"></span>@endif
        </div>
        @if ($aktif->isEmpty())
          <p class="kosong">@include('threatwatch::ikon', ['nama' => 'perisai'])<b>Tidak ada IP yang diblokir</b>IP yang diblokir otomatis atau dari formulir akan muncul di sini.</p>
        @else
          <div class="saring-blokir" data-saring-blokir="tw-aktif">
            <div class="saring" role="group" aria-label="Saring menurut asal blokir">
              @foreach ($saring as $kunci => [$ikon, $nama, $jumlah])
                <button type="button" value="{{ $kunci }}" aria-pressed="{{ $kunci === '' ? 'true' : 'false' }}">@include('threatwatch::ikon', ['nama' => $ikon]){{ $nama }} <small>{{ $jumlah }}</small></button>
              @endforeach
            </div>
            @if ($aktif->count() > 1)<button type="button" class="mini" data-semua-rincian aria-pressed="false">@include('threatwatch::ikon', ['nama' => 'buka-semua'])<span>Buka semua</span></button>@endif
          </div>
          <div class="gulir" tabindex="0" role="region" aria-label="IP yang sedang diblokir">
            <table class="ramping" id="tw-aktif">
              <colgroup><col class="l-pilih"><col class="l-ip"><col><col class="l-asal"><col class="l-tanggal"><col class="l-dua"></colgroup>
              <thead><tr><th class="s-pilih"><label><input type="checkbox" data-pilih-semua autocomplete="off"><span>Pilih semua</span></label></th><th>IP</th><th>Alasan</th><th>Diblokir</th><th>Sisa waktu</th><th><span class="sembunyi">Tindakan</span></th></tr></thead>
              <tbody>
                @foreach ($aktif as $b)
                  <tr data-jenis="{{ $b->sumber }}{{ $b->sampai ? '' : ' permanen' }}">
                    <td class="s-pilih"><label><input type="checkbox" name="id[]" value="{{ $b->id }}" form="tw-massal-aktif" data-pilih="{{ $b->nama() }}" @if (! $b->sampai) data-permanen @endif autocomplete="off" aria-label="Pilih {{ $b->nama() }}"></label></td>
                    <td class="s-ip">@include('threatwatch::alamat-ip', ['k' => $b, 'negara' => $negara[$b->jaring] ?? null, 'merah' => true, 'tulis' => $b->nama(), 'cek' => true])@foreach ($rincianIp($b) as $isi)<div class="lipat redup">{{ $isi }}</div>@endforeach</td>
                    <td class="s-halaman"><div class="satu" title="{{ $b->alasan }}. {{ $sumber($b) }}, {{ Tampilan::waktu($b->dibuat_pada) }}">{{ $b->alasan }}</div>
                      <div class="lipat redup">{{ Tampilan::keadaan($b) }}</div><div class="lipat redup asal-blokir">{{ $sumber($b) }}, {{ Tampilan::waktu($b->dibuat_pada) }}</div></td>
                    <td class="s-agen redup"><div class="satu">{{ $sumber($b) }}, {{ Tampilan::waktu($b->dibuat_pada) }}</div></td>
                    <td class="s-waktu">{{ Tampilan::sisa($b->sampai) }}</td>
                    <td class="s-aksi"><div class="aksi">
                      @if ($b->sampai)<form method="post" action="{{ route('threatwatch.blokir.permanen', $b->id) }}" data-yakin="Jadikan permanen?" data-tombol="Jadikan permanen" data-ip="{{ $b->nama() }}" data-alasan="{{ $b->alasan }}" data-lama="Permanen (tadinya {{ Tampilan::sisa($b->sampai) }})">@csrf<button class="mini bahaya" title="Jadikan permanen">Permanen</button></form>@endif
                      <form method="post" action="{{ route('threatwatch.blokir.lepas', $b->id) }}" data-yakin="Lepas blokir IP ini?" data-tombol="Lepas" data-warna="utama" data-catatan="IP ini langsung bisa membuka situs lagi." data-ip="{{ $b->nama() }}" data-alasan="{{ $b->alasan }}" data-lama="{{ $b->sampai ? 'Berakhir ' . Tampilan::sisa($b->sampai) : 'Permanen' }}">@csrf<button class="mini">Lepas</button></form>
                      <button type="button" class="polos buka-rincian" data-rincian aria-expanded="false" aria-label="Rincian">@include('threatwatch::ikon', ['nama' => 'rincian'])</button>
                    </div></td>
                  </tr>
                @endforeach
              </tbody>
            </table>
            <p class="kosong" data-blokir-kosong hidden>@include('threatwatch::ikon', ['nama' => 'cari'])<b>Tidak ada yang cocok</b>Ganti saringan atau kata pencariannya.</p>
          </div>
          <form class="massal" id="tw-massal-aktif" method="post" action="{{ route('threatwatch.blokir.massal') }}" data-massal hidden>
            @csrf
            <span><b data-jumlah></b> dipilih <button type="button" class="tautan" data-batal-pilih>Batal</button></span>
            <div class="aksi">
              <button class="mini bahaya" name="tindakan" value="permanen" data-judul="Jadikan :n IP permanen?" data-tombol="Jadikan permanen" data-lama="Permanen" data-pesan="Blokirnya tidak berakhir sendiri. Anda bisa melepasnya kapan saja.">Permanen</button>
              <button class="mini" name="tindakan" value="lepas" data-judul="Lepas blokir :n IP?" data-tombol="Lepas" data-warna="utama" data-catatan="Semuanya langsung bisa membuka situs lagi.">Lepas</button>
            </div>
          </form>
        @endif
      </section>
    </div>

    <section class="kartu tambah">
      <div class="kartu-kepala"><div class="arti"><h2>Blokir IP</h2><p class="redup kecil">Tutup akses IP yang Anda curigai, tanpa menunggu sistem.</p></div></div>
      @include('threatwatch::formulir-blokir', ['yakin' => true])
      <p class="redup kecil catatan">IPv6 diblokir satu jaringan (/64). Blokir berlaku di seluruh situs dan bisa dilepas kapan saja.</p>
    </section>
  </div>
@endsection

@section('dialog')
  {{-- Konfirmasi untuk formulir [data-yakin]: isinya dari atribut data-nya, atau dari isian formulirnya (dasbor.js). --}}
  <dialog id="dialog-yakin" role="alertdialog" aria-labelledby="tw-judul-yakin" aria-describedby="tw-isi-yakin">
    <div class="dialog-kepala"><h2 id="tw-judul-yakin"></h2><button type="button" class="polos" data-tutup aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></div>
    <div class="formulir" id="tw-isi-yakin">
      <dl class="yakin">
        <div><dt>Alamat IP</dt><dd class="mono" data-isi="ip"></dd></div>
        <div><dt>Alasan</dt><dd data-isi="alasan"></dd></div>
        <div><dt>Lama</dt><dd data-isi="lama"></dd></div>
      </dl>
      <p class="redup" data-isi="catatan"></p>
      <div class="aksi"><button type="button" data-tutup autofocus>Batal</button><button type="button" data-ya></button></div>
    </div>
  </dialog>
@endsection
