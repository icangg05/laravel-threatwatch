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
  $bisaPerbarui = ! $halangan && ! ($pembaruan && in_array($pembaruan['selesai'], [null, 'siap'], true)); // satu pembaruan pada satu waktu
  // Alamat yang panjang dipotong setelah garis miring, bukan di tengah nama berkasnya.
  $alamat = fn (string $berkas) => new \Illuminate\Support\HtmlString(str_replace('/', '/<wbr>', e($berkas)));
@endphp

@section('aksi')
  <form method="post" action="{{ route('threatwatch.pemeriksaan.langkah') }}" data-periksa-situs>@csrf<button class="utama">@include('threatwatch::ikon', ['nama' => 'pemeriksaan'])<span>Periksa<span class="panjang"> sekarang</span></span></button></form>
@endsection

@section('isi')
  <div class="kartu kemajuan" data-kemajuan hidden>
    <div><span class="bekerja"><i class="putar" aria-hidden="true"></i><b data-kerja role="status">Mendata berkas</b></span><span class="redup mono" data-persen></span></div>
    <progress max="100" aria-label="Kemajuan pemeriksaan"></progress>
  </div>
  @if ($hasil['galat'] ?? null)<p class="kabar">{{ $hasil['galat'] }}</p>@endif

  <div class="tata-atur">
    <div>
      @if ($pembaruan)@include('threatwatch::pembaruan', ['p' => $pembaruan])@endif
      <section class="kartu">
        <div class="kartu-kepala"><div class="arti"><h2>Berkas berbahaya @if ($hasil)<span class="hitung">{{ count($bahaya) }}</span>@endif</h2>
          <p class="redup kecil">{{ $hasil ? "{$n($hasil['banyak'])} berkas diperiksa, terakhir {$jam($hasil['waktu'])}." : 'Webshell, skrip asing, dan sisipan judi online.' }}</p></div></div>
        @if (! $hasil)
          <p class="kosong">@include('threatwatch::ikon', ['nama' => 'pemeriksaan'])<b>Belum pernah diperiksa</b>Tekan Periksa sekarang. Kode yang ada sekarang menjadi patokan untuk mengenali perubahan berikutnya.</p>
        @elseif (! $bahaya)
          <p class="kosong">@include('threatwatch::ikon', ['nama' => 'perisai'])<b>Tidak ada berkas berbahaya</b>Diperiksa lagi sendiri setiap beberapa jam. Temuan baru dikabarkan ke Telegram.</p>
        @else
          <ul class="temuan">
            @foreach ($bahaya as $b)
              <li>
                <div><b>{{ $alamat($b['berkas']) }}</b>
                  <p>{{ PemeriksaBerkas::LABEL[$b['jenis']] ?? $b['jenis'] }}@if ($b['waktu']), <span class="redup">berubah {{ $jam($b['waktu']) }}</span>@endif</p>
                  @if ($b['cuplikan'] !== '')<code>{{ $b['cuplikan'] }}</code>@endif</div>
                <div class="aksi lembut"><form method="post" action="{{ route('threatwatch.pemeriksaan.aman') }}" data-yakin="Tandai aman?" data-tombol="Tandai aman" data-warna="utama" data-berkas="{{ $b['berkas'] }}" data-alasan="{{ PemeriksaBerkas::LABEL[$b['jenis']] ?? $b['jenis'] }}" data-catatan="Lakukan hanya bila Anda tahu dari mana asalnya. Bila isinya berubah, temuan ini muncul lagi.">@csrf<input type="hidden" name="id" value="{{ $b['id'] }}"><button class="mini">Tandai aman</button></form>
                  @if ($b['hapus'] ?? false)<form method="post" action="{{ route('threatwatch.pemeriksaan.hapus') }}" data-yakin="Hapus berkas ini?" data-tombol="Hapus" data-berkas="{{ $b['berkas'] }}" data-alasan="{{ PemeriksaBerkas::LABEL[$b['jenis']] ?? $b['jenis'] }}" data-catatan="Berkasnya langsung tidak bisa dibuka lagi. Untuk berjaga-jaga, salinannya disimpan {{ Pemeriksa::SIMPAN_HARI }} hari di storage/framework/threatwatch/terhapus.">@csrf<input type="hidden" name="id" value="{{ $b['id'] }}"><button class="mini bahaya">Hapus</button></form>@endif</div>
              </li>
            @endforeach
          </ul>
          <p class="redup kecil catatan">Bila bukan milik Anda, ganti juga sandi hosting dan sandi admin.@if (collect($bahaya)->contains(fn ($b) => ! ($b['hapus'] ?? false))) Yang tanpa tombol Hapus adalah bagian dari situsnya: unggah lagi berkas aslinya.@endif</p>
        @endif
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

      @if ($paket)
        <section class="kartu" id="paket">
          <div class="kartu-kepala"><div class="arti"><h2>Paket bercelah <span class="hitung">{{ count($paket) }}</span></h2><p class="redup kecil">Celahnya sudah diumumkan, jadi cara menembusnya bisa dicari siapa saja.</p></div>
            @if ($bisaPerbarui)<form method="post" action="{{ route('threatwatch.pembaruan.rencana') }}" data-sekali>@csrf<input type="hidden" name="jenis" value="paket"><button class="utama">Perbarui paket</button></form>@endif</div>
          <table class="paket">
            <thead><tr><th>Paket</th><th>Terpasang</th><th>Aman</th><th>Tingkat</th></tr></thead>
            <tbody>
              @foreach ($paket as $p)
                <tr><td><details><summary>{{ $alamat($p['nama']) }}</summary><ul>@foreach ($p['celah'] as $c)<li>@if ($c['tautan'])<a href="{{ $c['tautan'] }}" target="_blank" rel="noopener noreferrer">{{ $c['judul'] ?: $c['id'] }}</a>@else{{ $c['judul'] ?: $c['id'] }}@endif <small class="redup">{{ PaketRentan::NAMA[$c['tingkat']] }}</small></li>@endforeach</ul></details></td>
                  <td class="mono">{{ $p['versi'] }}</td><td class="mono">{{ $p['aman'] ?? 'Belum ada' }}</td>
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
      @if (! $pembaruan && $cadangan)@include('threatwatch::pembaruan', ['p' => null])@endif
    </div>

    <div><section class="kartu">
      <div class="kartu-kepala"><div class="arti"><h2>Kesehatan</h2><p class="redup kecil">Setelan yang membuat situs mudah ditembus.</p></div></div>
      <ul class="status tegak">
        @foreach ($kesehatan as $k)
          <li class="{{ $k['keadaan'] }}"><span class="bulat">@include('threatwatch::ikon', ['nama' => ['baik' => 'centang', 'tanya' => 'tanya-saja'][$k['keadaan']] ?? 'seru'])</span>
            <div><b>{{ $k['judul'] }}</b><p>{{ $k['isi'] }} @if ($k['kunci'] === 'paket' && $paket)<a href="#paket">Lihat paketnya</a>@elseif ($k['kunci'] === 'rilis' && $k['keadaan'] === 'ingat')<a href="https://github.com/icangg05/laravel-threatwatch#memperbarui" target="_blank" rel="noopener noreferrer">Cara memperbarui</a>@endif</p>
              @if ($k['kunci'] === 'rilis' && $k['keadaan'] === 'ingat' && $bisaPerbarui)
                <form method="post" action="{{ route('threatwatch.pembaruan.rencana') }}" data-sekali>@csrf<input type="hidden" name="jenis" value="threatwatch"><button class="mini">Perbarui Threatwatch</button></form>
              @endif
              @if ($k['kunci'] === 'unggahan' && $k['keadaan'] === 'ingat')
                @if ($apache)<form method="post" action="{{ route('threatwatch.htaccess') }}">@csrf<button class="mini">Kunci sekarang</button></form>
                @else<p><a href="https://github.com/icangg05/laravel-threatwatch#nginx" target="_blank" rel="noopener noreferrer">Aturan untuk nginx</a></p>@endif
              @endif</div></li>
        @endforeach
      </ul>
    </section></div>
  </div>
@endsection

@section('dialog')
  @include('threatwatch::dialog-yakin', ['baris' => ['berkas' => 'Berkas', 'alasan' => 'Alasan']])
  @if ($cadangan)
    <dialog id="dialog-kembalikan" aria-labelledby="tw-judul-kembalikan">
      <div class="dialog-kepala"><h2 id="tw-judul-kembalikan">Kembalikan paket yang lama?</h2><button type="button" class="polos" data-tutup aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></div>
      <form class="formulir" method="post" action="{{ route('threatwatch.pembaruan.kembalikan') }}" data-sekali>@csrf
        <p class="redup">{{ count($cadangan['ubah']) }} paket kembali ke versi sebelum {{ $jam($cadangan['waktu']) }}, termasuk celah yang sudah ditutup. Situsnya tertutup beberapa detik.</p>
        @include('threatwatch::sandi', ['nama' => 'sandi', 'label' => 'Sandi dasbor', 'otomatis' => 'current-password'])
        <div class="aksi"><button type="button" data-tutup>Batal</button><button class="bahaya">Kembalikan</button></div>
      </form>
    </dialog>
  @endif
@endsection
