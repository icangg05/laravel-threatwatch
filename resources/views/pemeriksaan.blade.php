@extends('threatwatch::rangka')
@section('judul', 'Pemeriksaan')
@php
  use Threatwatch\PaketRentan;
  use Threatwatch\Pemeriksa;
  use Threatwatch\PemeriksaBerkas;
  use Threatwatch\Tampilan;

  $n = fn ($angka) => number_format($angka, 0, ',', '.');
  $jam = fn (?int $waktu) => $waktu ? Tampilan::waktu(\Illuminate\Support\Carbon::createFromTimestamp($waktu)) : null;
  $bahaya = $hasil['bahaya'] ?? [];
  $berubah = $hasil['jumlah_berubah'] ?? 0;
  $urutan = ['buruk' => 0, 'ingat' => 1, 'tanya' => 2, 'baik' => 3];
  $kesehatan = collect($kesehatan)->sortBy(fn ($k) => $urutan[$k['keadaan']]);
  $lokal = app()->environment('local');
  $menunggu = $pembaruan && in_array($pembaruan['selesai'], [null, 'siap'], true); // satu pembaruan pada satu waktu
  $bisaPerbarui = ! $halangan && ! $menunggu;
  $bisaKembali = $cadangan && ! $menunggu;
  // Alamat yang panjang dipotong setelah garis miring, bukan di tengah nama berkasnya.
  $alamat = fn (string $berkas) => new \Illuminate\Support\HtmlString(str_replace('/', '/<wbr>', e($berkas)));
  $jumlahBahaya = Pemeriksa::jumlahBahaya($hasil);
  // Untuk konfirmasi tindakan massal: folder mana saja yang kena, bukan nama berkasnya satu per satu.
  $induk = fn (string $berkas) => implode('/', array_slice(explode('/', dirname($berkas)), 0, 2));
@endphp

@section('aksi')
  <form method="post" action="{{ route('threatwatch.pemeriksaan.langkah') }}" data-periksa-situs>@csrf<button class="utama">@include('threatwatch::ikon', ['nama' => 'pemeriksaan'])<span>Periksa berkas</span></button></form>
@endsection

@section('isi')
  <div class="kartu kemajuan" data-kemajuan data-tanya="{{ route('threatwatch.pembaruan.keadaan') }}" hidden>
    <div><span class="bekerja"><i class="putar" aria-hidden="true"></i><b data-kerja role="status">Mendata berkas</b></span><span class="redup mono" data-persen></span></div>
    <progress max="100" aria-label="Kemajuan"></progress>
    <p class="redup kecil" data-tetap hidden>Prosesnya tetap berjalan di server walaupun halaman ini ditutup.</p>
  </div>
  {{-- Isi [data-bagian] diganti tanpa memuat ulang halaman setelah sebuah tindakan (dasbor.js), hanya di bagian yang berubah. --}}
  <div class="selubung" data-bagian="galat">@if ($hasil['galat'] ?? null)<p class="kabar">{{ $hasil['galat'] }}</p>@endif</div>

  <div class="tata-atur">
    <div>
      <div class="selubung" data-bagian="pembaruan">@if ($pembaruan)@include('threatwatch::pembaruan', ['p' => $pembaruan])@endif</div>
      <div class="selubung" data-bagian="berkas">
      <section class="kartu">
        <div class="kartu-kepala"><div class="arti"><h2>Berkas berbahaya @if ($hasil)<span class="hitung">{{ $n($jumlahBahaya) }}</span>@endif</h2>
          <p class="redup kecil">{{ $hasil ? "{$n($hasil['banyak'])} berkas diperiksa, terakhir {$jam($hasil['waktu'])}." : 'Webshell, skrip asing, dan sisipan judi online.' }}</p></div>
          @if ($bahaya)<a class="tombol" href="{{ route('threatwatch.pemeriksaan.unduh') }}">@include('threatwatch::ikon', ['nama' => 'unduh'])Unduh JSON</a>@endif
          @if (count($bahaya) > 1)<span class="berikon cari-blokir">@include('threatwatch::ikon', ['nama' => 'cari'])<input type="search" data-cari-temuan placeholder="Cari berkas atau folder" aria-label="Cari di daftar temuan"></span>@endif</div>
        @if (! $hasil)
          <p class="kosong">@include('threatwatch::ikon', ['nama' => 'pemeriksaan'])<b>Belum pernah diperiksa</b>Tekan Periksa berkas. Kode yang ada sekarang menjadi patokan untuk mengenali perubahan berikutnya.</p>
        @elseif (! $bahaya)
          <p class="kosong">@include('threatwatch::ikon', ['nama' => 'perisai'])<b>Tidak ada berkas berbahaya</b>Diperiksa lagi sendiri setiap beberapa jam. Temuan baru dikabarkan ke Telegram.</p>
        @else
          @if (count($bahaya) > 1)
            <div class="pilih-temuan"><label><input type="checkbox" data-pilih-semua autocomplete="off">Pilih semua</label>
              @if ($jumlahBahaya > count($bahaya))<span class="redup kecil">Ditampilkan {{ $n(count($bahaya)) }}, sisanya muncul setelah ini ditangani.</span>@endif</div>
          @endif
          <div class="temuan-gulir" tabindex="0" role="region" aria-label="Daftar berkas berbahaya">
            <ul class="temuan">
              @foreach ($bahaya as $b)
                @php([$hapus, $label] = [$b['hapus'] ?? false, PemeriksaBerkas::LABEL[$b['jenis']] ?? $b['jenis']])
                <li>
                  @if (count($bahaya) > 1)<label class="centang"><input type="checkbox" value="{{ $b['id'] }}" data-pilih="{{ $b['berkas'] }}" data-induk="{{ $induk($b['berkas']) }}" @if (! $hapus) data-aplikasi @endif @if (in_array($b['jenis'], PemeriksaBerkas::GAWAT, true)) data-gawat @endif autocomplete="off" aria-label="Pilih {{ $b['berkas'] }}"></label>@endif
                  <div><b>{{ $alamat($b['berkas']) }}</b>
                    <p>{{ $label }}@if ($b['waktu']), <span class="redup">berubah {{ $jam($b['waktu']) }}</span>@endif</p>
                    @if ($b['cuplikan'] !== '')<code>{{ $b['cuplikan'] }}</code>@endif</div>
                  <div class="aksi lembut"><button class="mini" form="tw-aman" name="id" value="{{ $b['id'] }}" data-berkas="{{ $b['berkas'] }}" data-alasan="{{ $label }}">Tandai aman</button>
                    @if ($hapus)<button class="mini bahaya" form="tw-hapus" name="id" value="{{ $b['id'] }}" data-berkas="{{ $b['berkas'] }}" data-alasan="{{ $label }}">Hapus</button>@endif</div>
                </li>
              @endforeach
            </ul>
            <p class="kosong" data-temuan-kosong hidden>@include('threatwatch::ikon', ['nama' => 'cari'])<b>Tidak ada yang cocok</b>Ganti kata pencariannya.</p>
          </div>
          {{-- Dipakai tombol di semua baris, supaya teksnya tidak berulang sampai seribu kali. --}}
          <form id="tw-aman" method="post" action="{{ route('threatwatch.pemeriksaan.aman') }}" data-yakin="Tandai aman?" data-tombol="Tandai aman" data-warna="utama" data-catatan="Lakukan hanya bila Anda tahu dari mana asalnya. Bila isinya berubah, temuan ini muncul lagi." hidden>@csrf</form>
          @if (collect($bahaya)->contains(fn ($b) => $b['hapus'] ?? false))<form id="tw-hapus" method="post" action="{{ route('threatwatch.pemeriksaan.hapus') }}" data-yakin="Hapus berkas ini?" data-tombol="Hapus" data-catatan="Berkasnya langsung tidak bisa dibuka lagi. Salinannya disimpan {{ Pemeriksa::SIMPAN_HARI }} hari, jadi masih bisa dikembalikan." hidden>@csrf</form>@endif
          @if (count($bahaya) > 1)
            {{-- Bilah tindakan massal, muncul setelah ada yang dicentang (dasbor.js). data-kecuali: yang bertanda itu tidak ikut. --}}
            <form class="massal" method="post" data-massal="berkas" hidden>
              @csrf
              <input type="hidden" name="id" data-gabungan>
              <span><b data-jumlah></b> dipilih <button type="button" class="tautan" data-batal-pilih>Batal</button></span>
              <div class="aksi">
                <button class="mini" formaction="{{ route('threatwatch.pemeriksaan.aman') }}" data-tindakan data-kecuali="gawat" data-judul="Tandai :n berkas aman?" data-tombol="Tandai aman" data-warna="utama" data-pesan="Lakukan hanya bila Anda tahu dari mana asalnya. Yang isinya berubah akan muncul lagi." data-sisa=":n berciri webshell tidak ikut: lihat isinya satu per satu.">Tandai aman</button>
                <button class="mini bahaya" formaction="{{ route('threatwatch.pemeriksaan.hapus') }}" data-tindakan data-kecuali="aplikasi" data-judul="Hapus :n berkas?" data-tombol="Hapus" data-pesan="Pastikan foldernya bukan milik situs lain yang masih dipakai. Berkasnya langsung tidak bisa dibuka lagi, tetapi bisa dikembalikan selama {{ Pemeriksa::SIMPAN_HARI }} hari." data-sisa=":n bagian dari aplikasinya tidak ikut dihapus.">Hapus</button>
              </div>
            </form>
          @endif
          <p class="redup kecil catatan dilewati">Bila bukan milik Anda, ganti juga sandi hosting dan sandi admin.@if (collect($bahaya)->contains(fn ($b) => ! ($b['hapus'] ?? false))) Yang tanpa tombol Hapus adalah bagian dari situsnya: unggah lagi berkas aslinya.@endif</p>
        @endif
        @if ($hasil['situs'] ?? [])<p class="redup kecil catatan dilewati">Situs lain, hanya dicari ciri jahat dan perubahannya: @foreach ($hasil['situs'] as [$folder, $sebab])<span class="mono">{{ $folder }}</span> ({{ $sebab }}){{ $loop->last ? '.' : ', ' }}@endforeach</p>@endif
        @if ($hasil['dilewati'] ?? [])<p class="redup kecil catatan dilewati">Tidak diperiksa: @foreach ($hasil['dilewati'] as [$folder, $sebab])<span class="mono">{{ $folder }}</span> ({{ $sebab }}){{ $loop->last ? '.' : ', ' }}@endforeach</p>@endif
      </section>

      <section class="kartu">
        <div class="kartu-kepala"><div class="arti"><h2>Kode berubah @if ($berubah)<span class="hitung">{{ $n($berubah) }}</span>@endif</h2>
          <p class="redup kecil">{{ match (true) {
            $lokal => 'Tidak diikuti di komputer lokal (APP_ENV=local), karena kodenya memang sering berubah.',
            ! $hasil => 'Terisi setelah pemeriksaan pertama.',
            $berubah > 0 => 'Wajar bila Anda baru mengunggah pembaruan. Bila tidak, ada orang lain yang mengubahnya.',
            default => 'Tidak ada yang berubah sejak terakhir Anda setujui.',
          } }}</p></div>
          @if ($berubah)<form method="post" action="{{ route('threatwatch.pemeriksaan.terima') }}" data-yakin="Ini pembaruan Anda?" data-tombol="Ya, setujui" data-warna="utama" data-berkas="{{ $n($berubah) }} berkas kode" data-catatan="Isinya yang sekarang menjadi patokan baru. Lakukan hanya bila Anda sendiri yang mengunggahnya.">@csrf<input type="hidden" name="tanda" value="{{ $hasil['tanda'] }}"><button>Ini pembaruan saya</button></form>@endif
        </div>
        @foreach ($kelompok as $folder => $isi)
          <details class="kelompok">
            <summary><span>{{ $alamat($folder) }}</span><small class="redup">{{ collect($isi)->countBy(1)->map(fn ($jumlah, $apa) => "$jumlah $apa")->implode(', ') }}</small></summary>
            <ul>@foreach ($isi as [$berkas, $apa, $waktu])<li><span>{{ $alamat($berkas) }}</span><small class="redup">{{ $apa }}{{ $waktu ? " {$jam($waktu)}" : '' }}</small></li>@endforeach</ul>
          </details>
        @endforeach
        @if ($berubah > count($hasil['berubah'] ?? []))<p class="redup kecil catatan dilewati">Dan {{ $n($berubah - count($hasil['berubah'])) }} berkas lain.</p>@endif
      </section>
      </div>

      <div class="selubung" data-bagian="paket">
      @if ($paket)
        <section class="kartu" id="paket">
          <div class="kartu-kepala"><div class="arti"><h2>Paket bercelah <span class="hitung">{{ count($paket) }}</span></h2><p class="redup kecil">Celahnya sudah diumumkan, jadi cara menembusnya bisa dicari siapa saja.</p></div>
            @if ($bisaPerbarui)<form method="post" action="{{ route('threatwatch.pembaruan.rencana') }}" data-proses>@csrf<input type="hidden" name="jenis" value="paket"><button class="utama">Perbarui paket</button></form>@endif</div>
          <table class="paket">
            <thead><tr><th>Paket</th><th>Terpasang</th><th>Aman</th><th>Tingkat</th></tr></thead>
            <tbody>
              @foreach ($paket as $p)
                <tr><td><details><summary>{{ $alamat($p['nama']) }}</summary><ul>@foreach ($p['celah'] as $c)<li>@if ($c['tautan'])<a href="{{ $c['tautan'] }}" target="_blank" rel="noopener noreferrer">{{ $c['judul'] ?: $c['id'] }}</a>@else{{ $c['judul'] ?: $c['id'] }}@endif <small class="redup">{{ PaketRentan::NAMA[$c['tingkat']] }}</small></li>@endforeach</ul></details></td>
                  <td class="mono">{{ $p['versi'] }}</td><td class="mono">{{ $p['aman'] ?? 'Belum ada' }}@if (PaketRentan::versiBesar($p['versi'], $p['aman']))<small class="redup">Versi besar, perbarui manual</small>@endif</td>
                  <td><span class="tanda {{ [3 => 'merah', 2 => 'kuning'][$p['tingkat']] ?? '' }}">{{ PaketRentan::NAMA[$p['tingkat']] }}</span></td></tr>
              @endforeach
            </tbody>
          </table>
          @if ($halangan)
          <div class="kartu-isi isian perintah">
            <label class="nama" for="tw-perintah">Perbarui lewat komputer Anda</label>
            <span class="sandi"><input id="tw-perintah" value="composer update {{ implode(' ', array_column($paket, 'nama')) }} -W" readonly spellcheck="false"><button type="button" class="polos" data-salin="tw-perintah" aria-label="Salin perintah" title="Salin">@include('threatwatch::ikon', ['nama' => 'salin'])@include('threatwatch::ikon', ['nama' => 'centang'])</button></span>
            <small>Tombol Perbarui tidak bisa dipakai di sini: {{ $halangan }} Jalankan perintah ini, uji situsnya, lalu unggah folder <code>vendor</code> dan <code>composer.lock</code>.</small>
          </div>
          @endif
        </section>
      @endif
      </div>
    </div>

    <div>
    <div class="selubung" data-bagian="keadaan">
    <section class="kartu">
      <div class="kartu-kepala"><div class="arti"><h2>Pembaruan</h2><p class="redup kecil">Masing-masing diperiksa dan dipasang terpisah.</p></div></div>
      <ul class="status tegak">
        @foreach ($versi as $kunci => $k)
          <li class="{{ $k['keadaan'] }}"><span class="bulat">@include('threatwatch::ikon', ['nama' => ['baik' => 'centang', 'tanya' => 'tanya-saja'][$k['keadaan']] ?? 'seru'])</span>
            <div><b>{{ $k['judul'] }}</b><p>{{ $k['isi'] }} @if ($kunci === 'paket' && $paket)<a href="#paket">Lihat paketnya</a>@elseif ($kunci === 'rilis' && $k['keadaan'] === 'ingat')<a href="https://github.com/icangg05/laravel-threatwatch#memperbarui" target="_blank" rel="noopener noreferrer">Cara memperbarui</a>@endif</p>
              @if ($k['waktu'])<p class="kecil">Diperiksa {{ $jam($k['waktu']) }}</p>@endif
              <div class="aksi">
                <form method="post" action="{{ route('threatwatch.pemeriksaan.versi', $kunci) }}" data-lunak>@csrf<button class="mini">@include('threatwatch::ikon', ['nama' => 'segarkan']){{ $kunci === 'paket' ? 'Periksa celah' : 'Periksa versi' }}</button></form>
                @if ($kunci === 'rilis' && $k['keadaan'] === 'ingat' && $bisaPerbarui)
                  <form method="post" action="{{ route('threatwatch.pembaruan.rencana') }}" data-proses>@csrf<input type="hidden" name="jenis" value="threatwatch"><button class="mini utama">Perbarui Threatwatch</button></form>
                @endif
              </div></div></li>
        @endforeach
      </ul>
    </section>

    <section class="kartu">
      <div class="kartu-kepala"><div class="arti"><h2>Kesehatan</h2><p class="redup kecil">Setelan yang membuat situs mudah ditembus. Diperiksa bersama berkas.</p></div></div>
      <ul class="status tegak">
        @foreach ($kesehatan as $k)
          <li class="{{ $k['keadaan'] }}"><span class="bulat">@include('threatwatch::ikon', ['nama' => ['baik' => 'centang', 'tanya' => 'tanya-saja'][$k['keadaan']] ?? 'seru'])</span>
            <div><b>{{ $k['judul'] }}</b><p>{{ $k['isi'] }}</p>
              @if ($k['kunci'] === 'unggahan' && $k['keadaan'] === 'ingat')
                @if ($apache)<form method="post" action="{{ route('threatwatch.htaccess') }}">@csrf<button class="mini">Kunci sekarang</button></form>
                @else<p><a href="https://github.com/icangg05/laravel-threatwatch#nginx" target="_blank" rel="noopener noreferrer">Aturan untuk nginx</a></p>@endif
              @endif</div></li>
        @endforeach
      </ul>
    </section>
    </div>

    {{-- Jarang dipakai, jadi dilipat. --}}
    <div class="selubung" data-bagian="semula">
    @if ($bisaKembali || $terhapus)
      <details class="kartu semula">
        <summary>Kembalikan ke semula</summary>
        @if ($bisaKembali)
          <div><p>{{ $cadangan['jenis'] === 'threatwatch' ? 'Threatwatch' : 'Paket' }} diperbarui {{ $jam($cadangan['waktu']) }}. <span class="redup">Versi sebelumnya disimpan sampai {{ Tampilan::tanggal(\Illuminate\Support\Carbon::createFromTimestamp($cadangan['waktu'])->addDays(Threatwatch\Pembaru::SIMPAN_HARI)) }}.</span></p>
            <button type="button" class="mini" data-dialog="dialog-kembalikan">Kembalikan versinya</button></div>
        @endif
        @if ($terhapus)
          <form method="post" action="{{ route('threatwatch.pemeriksaan.pulihkan') }}" data-yakin="Kembalikan {{ $n($terhapus['jumlah']) }} berkas?" data-tombol="Kembalikan" data-warna="utama" data-catatan="Berkasnya ditaruh lagi di tempat semula dan bisa dibuka seperti sebelumnya. Lakukan hanya bila ternyata salah hapus.">@csrf<input type="hidden" name="id" value="{{ $terhapus['id'] }}">
            <p>{{ $n($terhapus['jumlah']) }} berkas dihapus {{ $jam($terhapus['waktu']) }}. <span class="redup">Salinannya disimpan sampai {{ Tampilan::tanggal(\Illuminate\Support\Carbon::createFromTimestamp($terhapus['waktu'])->addDays(Pemeriksa::SIMPAN_HARI)) }}.</span></p>
            <button class="mini">Kembalikan berkasnya</button></form>
        @endif
      </details>
    @endif
    </div>
    </div>
  </div>
@endsection

@section('dialog')
  @include('threatwatch::dialog-yakin', ['baris' => ['berkas' => 'Berkas', 'alasan' => 'Alasan']])
  <div data-bagian="kembalikan">
  @if ($cadangan)
    <dialog id="dialog-kembalikan" aria-labelledby="tw-judul-kembalikan">
      <div class="dialog-kepala"><h2 id="tw-judul-kembalikan">Kembalikan paket yang lama?</h2><button type="button" class="polos" data-tutup aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></div>
      <form class="formulir" method="post" action="{{ route('threatwatch.pembaruan.kembalikan') }}" data-proses>@csrf
        <p class="redup">{{ count($cadangan['ubah']) }} paket kembali ke versi sebelum {{ $jam($cadangan['waktu']) }}, termasuk celah yang sudah ditutup. Situsnya tertutup beberapa detik.</p>
        @include('threatwatch::sandi', ['nama' => 'sandi', 'label' => 'Sandi dasbor', 'konfirmasi' => true])
        <div class="aksi"><button type="button" data-tutup>Batal</button><button class="bahaya">Kembalikan</button></div>
      </form>
    </dialog>
  @endif
  </div>
@endsection
