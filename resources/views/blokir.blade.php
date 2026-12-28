@extends('threatwatch::rangka')
@section('judul', 'Blokir')
@php
  use Threatwatch\Tampilan;
  // IPv6 diblokir satu jaringan; di rinciannya terlihat IP yang menyebabkannya.
  $rincianIp = fn ($b) => array_filter([$b->nama() === $b->ip ? null : "IP: {$b->ip}", Tampilan::negara($negara[$b->jaring] ?? null)]);
  $sumber = fn ($b) => ['otomatis' => 'Otomatis', 'login' => 'Otomatis, login', 'manual' => 'Oleh ' . ($b->oleh ?? 'admin')][$b->sumber] ?? $b->sumber;
  $alamat = fn (array $ganti) => route('threatwatch.blokir', array_filter($ganti + $saring));
  $pilihanAsal = [
    '' => ['daftar', 'Semua', $aktif->count()],
    'otomatis' => ['peringatan', 'Serangan', $aktif->where('sumber', 'otomatis')->count()],
    'login' => ['kunci', 'Login', $aktif->where('sumber', 'login')->count()],
    'manual' => ['orang', 'Manual', $aktif->where('sumber', 'manual')->count()],
    'permanen' => ['blokir', 'Permanen', $aktif->whereNull('sampai')->count()],
  ];
@endphp

@section('aksi')
  {{-- Muncul bila daftarnya berubah selama halaman ini terbuka (dasbor.js). Daftarnya sendiri tidak ikut diganti, karena mungkin sedang dicentang. --}}
  <a class="tombol" href="{{ route('threatwatch.blokir') }}" data-daftar-baru hidden>@include('threatwatch::ikon', ['nama' => 'segarkan'])Tampilkan daftar terbaru</a>
  {{-- Hanya di layar sempit: di sana formulirnya ada di bawah daftar, bukan menempel di sampingnya. --}}
  <a class="tombol ke-formulir" href="#tw-tambah">@include('threatwatch::ikon', ['nama' => 'blokir'])Blokir IP</a>
@endsection

@section('isi')
  @include('threatwatch::angka-blokir')

  <div class="tata-blokir">
    <div class="daftar-blokir">
      {{-- Isi [data-bagian] diganti tanpa memuat ulang halaman saat berpindah halaman, menyaring, atau mencari (dasbor.js). --}}
      <div class="selubung" data-bagian="usulan">
      @if ($usulan->isNotEmpty())
        <section class="kartu usulan">
          <div class="kartu-kepala"><div class="arti"><h2>Usulan <span class="hitung">{{ $usulan->count() }}</span></h2><p class="redup kecil">Sudah melewati batas di Pengaturan, tetapi belum diblokir. Pilih Blokir, atau Abaikan bila bukan penyerang.</p></div>
            @if ($usulan->count() > 1)<button type="button" class="mini" data-semua-rincian aria-pressed="false">@include('threatwatch::ikon', ['nama' => 'buka-semua'])<span>Buka semua</span></button>@endif
          </div>
          <div>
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
                    <td class="s-aksi"><div class="aksi lembut">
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
          <form class="massal" id="tw-massal-usulan" method="post" action="{{ route('threatwatch.blokir.massal') }}" data-massal="ip" hidden>
            @csrf
            <span><b data-jumlah></b> dipilih <button type="button" class="tautan" data-batal-pilih>Batal</button></span>
            <div class="aksi">
              <label class="sembunyi" for="tw-massal-lama">Lama blokir</label>
              <select id="tw-massal-lama" name="lama">@foreach ($lama as $detik => $nama)<option value="{{ $detik }}" @selected($detik === 172800)>{{ $nama }}</option>@endforeach</select>
              <button class="mini" name="tindakan" value="abaikan" data-tindakan data-judul="Abaikan :n usulan?" data-tombol="Abaikan" data-warna="utama" data-lama="" data-catatan="Semuanya tetap bisa membuka situs. Yang melewati batas lagi akan diusulkan kembali.">Abaikan</button>
              <button class="mini bahaya" name="tindakan" value="blokir" data-tindakan data-judul="Blokir :n IP?" data-tombol="Blokir" data-catatan="Seluruh situs tertutup bagi IP tersebut. Anda bisa melepasnya kapan saja.">Blokir</button>
            </div>
          </form>
        </section>
      @endif
      </div>

      <section class="kartu aktif">
        <div class="kartu-kepala"><div class="arti"><h2>Sedang diblokir <span class="hitung" data-bagian="jumlah">{{ $aktif->count() }}</span></h2><p class="redup kecil">Tidak bisa membuka situs sampai waktunya habis atau Anda lepas.</p></div>
          @if ($aktif->isNotEmpty())<form class="berikon cari-blokir" role="search" data-cari-blokir>@if ($saring['asal'] ?? '')<input type="hidden" name="asal" value="{{ $saring['asal'] }}">@endif
            @include('threatwatch::ikon', ['nama' => 'cari'])<input type="search" name="cari" value="{{ $saring['cari'] ?? '' }}" maxlength="100" placeholder="Cari IP, alasan, negara" aria-label="Cari di daftar blokir"></form>@endif
        </div>
        <div data-bagian="aktif">
        @if ($aktif->isEmpty())
          <p class="kosong">@include('threatwatch::ikon', ['nama' => 'perisai'])<b>Tidak ada IP yang diblokir</b>IP yang diblokir otomatis atau dari formulir akan muncul di sini.</p>
        @else
          <div class="saring-blokir">
            <nav class="saring" aria-label="Saring menurut asal blokir">
              @foreach ($pilihanAsal as $kunci => [$ikon, $nama, $jumlah])
                <a href="{{ $alamat(['asal' => $kunci]) }}" @if (($saring['asal'] ?? '') === $kunci) aria-current="true" @endif>@include('threatwatch::ikon', ['nama' => $ikon]){{ $nama }} <small>{{ $jumlah }}</small></a>
              @endforeach
            </nav>
            @if ($daftar->count() > 1)<button type="button" class="mini" data-semua-rincian aria-pressed="false">@include('threatwatch::ikon', ['nama' => 'buka-semua'])<span>Buka semua</span></button>@endif
          </div>
          @if ($daftar->isEmpty())
            <p class="kosong">@include('threatwatch::ikon', ['nama' => 'cari'])<b>Tidak ada yang cocok</b>Ganti saringan atau kata pencariannya.</p>
          @else
          <div>
            <table class="ramping" id="tw-aktif">
              <colgroup><col class="l-pilih"><col class="l-ip"><col><col class="l-asal"><col class="l-tanggal"><col class="l-dua"></colgroup>
              <thead><tr><th class="s-pilih"><label><input type="checkbox" data-pilih-semua autocomplete="off"><span>Pilih semua</span></label></th><th>IP</th><th>Alasan</th><th>Diblokir</th><th>Sisa waktu</th><th><span class="sembunyi">Tindakan</span></th></tr></thead>
              <tbody>
                @foreach ($daftar as $b)
                  <tr>
                    <td class="s-pilih"><label><input type="checkbox" name="id[]" value="{{ $b->id }}" form="tw-massal-aktif" data-pilih="{{ $b->nama() }}" @if (! $b->sampai) data-permanen @endif autocomplete="off" aria-label="Pilih {{ $b->nama() }}"></label></td>
                    <td class="s-ip">@include('threatwatch::alamat-ip', ['k' => $b, 'negara' => $negara[$b->jaring] ?? null, 'merah' => true, 'tulis' => $b->nama(), 'cek' => true])@foreach ($rincianIp($b) as $isi)<div class="lipat redup">{{ $isi }}</div>@endforeach</td>
                    <td class="s-halaman"><div class="satu" title="{{ $b->alasan }}. {{ $sumber($b) }}, {{ Tampilan::waktu($b->dibuat_pada) }}">{{ $b->alasan }}</div>
                      <div class="lipat redup">{{ Tampilan::keadaan($b) }}</div><div class="lipat redup asal-blokir">{{ $sumber($b) }}, {{ Tampilan::waktu($b->dibuat_pada) }}</div></td>
                    <td class="s-agen redup"><div class="satu">{{ $sumber($b) }}, {{ Tampilan::waktu($b->dibuat_pada) }}</div></td>
                    <td class="s-waktu">{{ Tampilan::sisa($b->sampai) }}</td>
                    <td class="s-aksi"><div class="aksi lembut">
                      @if ($b->sampai)<form method="post" action="{{ route('threatwatch.blokir.permanen', $b->id) }}" data-yakin="Jadikan permanen?" data-tombol="Jadikan permanen" data-ip="{{ $b->nama() }}" data-alasan="{{ $b->alasan }}" data-lama="Permanen (tadinya {{ Tampilan::sisa($b->sampai) }})">@csrf<button class="mini bahaya" title="Jadikan permanen">Permanen</button></form>@endif
                      <form method="post" action="{{ route('threatwatch.blokir.lepas', $b->id) }}" data-yakin="Lepas blokir IP ini?" data-tombol="Lepas" data-warna="utama" data-catatan="IP ini langsung bisa membuka situs lagi." data-ip="{{ $b->nama() }}" data-alasan="{{ $b->alasan }}" data-lama="{{ $b->sampai ? 'Berakhir ' . Tampilan::sisa($b->sampai) : 'Permanen' }}">@csrf<button class="mini">Lepas</button></form>
                      <button type="button" class="polos buka-rincian" data-rincian aria-expanded="false" aria-label="Rincian">@include('threatwatch::ikon', ['nama' => 'rincian'])</button>
                    </div></td>
                  </tr>
                @endforeach
              </tbody>
            </table>
          </div>
          <form class="massal" id="tw-massal-aktif" method="post" action="{{ route('threatwatch.blokir.massal') }}" data-massal="ip" hidden>
            @csrf
            {{-- Bila "Pilih semua N IP" ditekan, yang dikirim saringannya, bukan centangnya. --}}
            <input type="hidden" name="semua" value="1" disabled>
            @foreach (['terbaru' => $cocok['terbaru']] + $saring as $isian => $nilai)<input type="hidden" name="{{ $isian }}" value="{{ $nilai }}">@endforeach
            <span><b data-jumlah></b> dipilih
              @if ($daftar->hasPages())<button type="button" class="tautan" data-cocok="{{ $cocok['jumlah'] }}" data-permanen="{{ $cocok['permanen'] }}" data-sebutan="{{ $saring ? 'Semua yang cocok dengan saringan' : 'Semua yang sedang diblokir' }}{{ $cocok['jumlah'] < $daftar->total() ? ", {$cocok['jumlah']} yang terbaru" : '' }}" hidden>{{ $cocok['jumlah'] < $daftar->total() ? "Pilih {$cocok['jumlah']} IP terbaru" : "Pilih semua {$cocok['jumlah']} IP" }}</button>@endif
              <button type="button" class="tautan" data-batal-pilih>Batal</button></span>
            <div class="aksi">
              <button class="mini bahaya" name="tindakan" value="permanen" data-judul="Jadikan :n IP permanen?" data-tombol="Jadikan permanen" data-tindakan data-kecuali="permanen" data-lama="Permanen" data-pesan="Blokirnya tidak berakhir sendiri. Anda bisa melepasnya kapan saja." data-sisa=":n lainnya memang sudah permanen.">Permanen</button>
              <button class="mini" name="tindakan" value="lepas" data-tindakan data-judul="Lepas blokir :n IP?" data-tombol="Lepas" data-warna="utama" data-catatan="Semuanya langsung bisa membuka situs lagi.">Lepas</button>
            </div>
          </form>
          @include('threatwatch::nomor-halaman', ['satuan' => 'IP'])
          @endif
        @endif
        </div>
      </section>
    </div>

    <section class="kartu tambah" id="tw-tambah">
      <div class="kartu-kepala"><div class="arti"><h2>Blokir IP</h2><p class="redup kecil">Tutup akses IP yang Anda curigai, tanpa menunggu sistem.</p></div></div>
      @include('threatwatch::formulir-blokir', ['yakin' => true])
      <p class="redup kecil catatan">IPv6 diblokir satu jaringan (/64). Blokir berlaku di seluruh situs dan bisa dilepas kapan saja.</p>
    </section>
  </div>
@endsection

@section('dialog')
  @include('threatwatch::dialog-yakin', ['baris' => ['ip' => 'Alamat IP', 'alasan' => 'Alasan', 'lama' => 'Lama']])
  @include('threatwatch::dialog-pemilik')
@endsection
