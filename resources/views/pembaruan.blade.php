{{-- Kartu pembaruan paket: kemajuannya, daftar versi yang menunggu persetujuan, dan hasil terakhir. $p: Pembaru::keadaan(), $cadangan: Pembaru::cadangan(). --}}
@php
  use Threatwatch\Pembaru;

  $selesai = $p['selesai'];
  $ubah = $p['ubah'] ?? $cadangan['ubah'] ?? [];
  $jenis = ($p['jenis'] ?? $cadangan['jenis'] ?? null) === 'threatwatch' ? 'Threatwatch' : 'paket';
  $bisaKembali = $cadangan && in_array($selesai, ['baik', 'gagal'], true);
  [$judul, $isi] = match (true) {
    $selesai === null => [$p['kerja'] === 'kembalikan' ? 'Mengembalikan paket' : ($p['kerja'] === 'rencana' ? 'Menyiapkan pembaruan' : "Memperbarui $jenis"), 'Halaman ini boleh ditutup, prosesnya tetap berjalan.'],
    $selesai === 'siap' => ['Siap diperbarui', "Situsnya belum diubah. Memakai $p[composer]."],
    $selesai === 'gagal' => ['Belum diperbarui', $p['galat']],
    $selesai === 'kembali' && $p['galat'] !== null => ['Gagal, paket lama dikembalikan', $p['galat']],
    $selesai === 'kembali' => ['Paket lama dikembalikan', "Situsnya memakai lagi versi yang lama sejak {$jam($p['waktu'])}."],
    default => [ucfirst($jenis) . ' sudah diperbarui', 'Dipasang ' . $jam($p['waktu'] ?? $cadangan['waktu']) . '. Yang diperiksa otomatis hanya halaman depan dan halaman login, jadi coba juga panel admin dan unggah berkas.'],
  };
@endphp
<section class="kartu pembaruan" id="pembaruan">
  <div class="kartu-kepala"><div class="arti"><h2>{{ $judul }}</h2><p class="redup kecil">{{ $isi }}</p></div>
    @if (in_array($selesai, ['baik', 'gagal', 'kembali'], true))<form method="post" action="{{ route('threatwatch.pembaruan.tutup') }}">@csrf<button class="polos" aria-label="Tutup" title="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></form>@endif
  </div>

  @if ($selesai === null)
    <div class="kemajuan" data-pembaruan data-tanya="{{ route('threatwatch.pembaruan.keadaan') }}">
      <div><b data-kerja role="status">{{ $p['tulisan'] }}</b><span class="redup mono" data-persen>{{ $p['persen'] }}%</span></div>
      <progress max="100" value="{{ $p['persen'] }}" aria-label="Kemajuan pembaruan"></progress>
    </div>
  @else
    @if ($p['rinci'] ?? '')<details class="kelompok"><summary><span>Rincian galatnya</span></summary><pre>{{ $p['rinci'] }}</pre></details>@endif

    @if ($ubah && in_array($selesai, ['siap', 'baik'], true))
      @if ($selesai === 'baik')<details class="kelompok"><summary><span>{{ count($ubah) }} paket berubah</span></summary>@endif
      <table class="paket versi">
        <thead><tr><th>Paket</th><th>{{ $selesai === 'siap' ? 'Sekarang' : 'Sebelumnya' }}</th><th>Menjadi</th></tr></thead>
        <tbody>@foreach ($ubah as $u)<tr><td>{{ $alamat($u['nama']) }}</td><td class="mono">@if ($u['dari'])<span class="lama">@include('threatwatch::ikon', ['nama' => 'turun']){{ $u['dari'] }}</span>@else<span class="redup">Baru</span>@endif</td><td class="mono"><span class="kini">@include('threatwatch::ikon', ['nama' => 'naik']){{ $u['ke'] }}</span></td></tr>@endforeach</tbody>
      </table>
      @if ($selesai === 'baik')</details>@endif
    @endif
    @foreach ($selesai === 'siap' ? $p['manual'] : [] as $m)
      <p class="kecil catatan dilewati"><b>{{ $m['nama'] }} {{ $m['versi'] }}</b> tetap bercelah: {{ $m['aman'] ? "perlu versi $m[aman], yang belum diizinkan composer.json. Perbarui di komputer Anda." : 'belum ada versi yang memperbaikinya.' }}</p>
    @endforeach

    @if ($selesai === 'siap')
      <form class="formulir setujui" method="post" action="{{ route('threatwatch.pembaruan.pasang') }}" data-proses>@csrf
        <input type="hidden" name="id" value="{{ $p['id'] }}">
        <div class="isian">
          <label class="nama" for="tw-darurat">Link darurat</label>
          <span class="sandi"><input id="tw-darurat" value="{{ Pembaru::linkDarurat($p['darurat']) }}" readonly spellcheck="false"><button type="button" class="polos" data-salin="tw-darurat" aria-label="Salin link darurat" title="Salin">@include('threatwatch::ikon', ['nama' => 'salin'])@include('threatwatch::ikon', ['nama' => 'centang'])</button></span>
          <small>Salin dulu. Bila situsnya galat setelah diperbarui, link ini mengembalikan paket yang lama. Setelah pembaruannya berhasil dan dasbor ini terbuka lagi, link ini tidak berlaku.</small>
        </div>
        @include('threatwatch::sandi', ['nama' => 'sandi', 'label' => 'Sandi dasbor', 'otomatis' => 'current-password', 'catatan' => 'Pengunjung melihat "Situs sedang diperbarui" selama beberapa detik saat paketnya ditukar.'])
        <div class="aksi"><button class="polos" type="submit" formaction="{{ route('threatwatch.pembaruan.tutup') }}" formnovalidate>Batal</button><button class="utama">Pasang sekarang</button></div>
      </form>
    @elseif ($bisaKembali)
      <div class="kartu-isi terakhir">
        @if ($lokal = Threatwatch\AlamatIp::komputerSendiri(request()->getHost()))
          <p class="redup kecil"><code>composer.lock</code> di proyek ini sudah ikut berubah, tinggal di-commit. Ke server, unggah <code>vendor</code>, <code>composer.json</code>, dan <code>composer.lock</code> bersama-sama.</p>
        @else
          <p class="redup kecil">Yang berubah baru di server ini. Taruh composer.lock ini di proyek di komputer Anda, lalu jalankan <code>composer install</code>. Tanpa itu, unggahan berikutnya membawa kembali versi lama.</p>
        @endif
        <div class="aksi">@unless ($lokal)<a class="tombol" href="{{ route('threatwatch.pembaruan.lock') }}">@include('threatwatch::ikon', ['nama' => 'unduh'])Unduh composer.lock</a>@endunless<button type="button" data-dialog="dialog-kembalikan">Kembalikan</button></div>
      </div>
    @endif
  @endif
</section>
