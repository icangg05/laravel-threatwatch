@php
  use Threatwatch\Tampilan;

  $ini = $hari->last();
  $kemarin = $hari[$hari->count() - 2];
  $tertinggi = max(4, $hari->max(fn ($h) => max($h['serangan'], $h['login_gagal'])));
  $langkah = (int) collect([1, 2, 5])->crossJoin([1, 10, 100, 1000, 10000])->map(fn ($p) => $p[0] * $p[1])->sort()->first(fn ($l) => $l * 4 >= $tertinggi, 50000);
  $atas = $langkah * 4;
  $n = fn ($angka) => number_format($angka, 0, ',', '.');

  // Keadaan perlindungan: [baik|ingat|buruk, judul, penjelasan, alamat, tulisan tautan]. Tanpa alamat, tulisannya menjadi
  // tombol yang memasang blok .htaccess.
  $atur = route('threatwatch.pengaturan');
  $status = [
    match (true) {
      $mode === 'lindungi' => ['baik', 'Serangan', 'Ditolak, dan IP yang mengulang diblokir.', null, null],
      $usulan->isNotEmpty() => ['ingat', 'Serangan', 'Dicatat, belum diblokir.', route('threatwatch.blokir'), "Lihat {$usulan->count()} usulan"],
      default => ['ingat', 'Serangan', 'Dicatat, belum diblokir.', $atur, 'Ubah mode'],
    },
    ['baik', 'Tebak sandi', "{$aturan['gagal_login']} kali salah dalam 1 jam, IP diblokir " . ($lama[$aturan['lama_blokir_login']] ?? 'sementara') . '.', null, null],
    match (true) {
      ! $bisaDitulis => ['buruk', 'Blokir tidak berjalan', 'Folder storage/framework/threatwatch tidak bisa ditulis. Samakan pemiliknya dengan pengguna server web.', null, null],
      $htaccess !== 'baik' => ['ingat', $htaccess === 'lama' ? 'Folder unggahan' : 'Halaman cache', sprintf(Threatwatch\Htaccess::PESAN[$htaccess], $berkasHtaccess), null, ['belum' => 'Pasang', 'salah' => 'Betulkan', 'lama' => 'Perbarui'][$htaccess] ?? null],
      default => ['baik', 'Halaman cache', 'Ikut tertutup bagi IP yang diblokir.', null, null],
    },
    match (true) {
      $pemeriksaan === null => ['ingat', 'Berkas situs', 'Belum pernah diperiksa.', route('threatwatch.pemeriksaan'), 'Periksa'],
      $pemeriksaan['bahaya'] !== [] => ['buruk', 'Berkas situs', $n(\Threatwatch\Pemeriksa::jumlahBahaya($pemeriksaan)) . ' temuan berbahaya.', route('threatwatch.pemeriksaan'), 'Lihat'],
      $pemeriksaan['jumlah_berubah'] > 0 => ['ingat', 'Berkas situs', $n($pemeriksaan['jumlah_berubah']) . ' berkas kode berubah.', route('threatwatch.pemeriksaan'), 'Lihat'],
      default => ['baik', 'Berkas situs', $n($pemeriksaan['banyak']) . ' berkas diperiksa, tidak ada temuan.', null, null],
    },
    ['baik', 'Sandi dasbor', $sandiAwal ? 'Dibuat acak oleh sistem, sudah aman.' : 'Memakai sandi buatan Anda.', null, null],
  ];
  $angka = [
    ['peringatan', 'merah', $ini['serangan'], 'Serangan hari ini', "kemarin {$n($kemarin['serangan'])}", route('threatwatch.lalu-lintas', ['jenis' => 'serangan'])],
    ['kunci', 'kuning', $ini['login_gagal'], 'Login gagal hari ini', "kemarin {$n($kemarin['login_gagal'])}", route('threatwatch.lalu-lintas', ['jenis' => 'login_gagal'])],
    ['blokir', 'abu', $jumlahBlokir, 'IP sedang diblokir', null, route('threatwatch.blokir')],
    ['tanya', 'biru', $ini['tidak_ada'], 'Alamat tidak ditemukan hari ini', "kemarin {$n($kemarin['tidak_ada'])}", route('threatwatch.lalu-lintas', ['jenis' => 'tidak_ada'])],
  ];
  $sepuluh = $asalNegara->take(10);
  $negaraLain = $asalNegara->slice(10);
@endphp
<div class="strip" data-angka="strip">
  @foreach ($angka as [$ikon, $warna, $jumlah, $nama, $banding, $alamat])
    <a href="{{ $alamat }}"><span class="lambang {{ $warna }}">@include('threatwatch::ikon', ['nama' => $ikon])</span><b>{{ $n($jumlah) }}@if ($banding)<small>{{ $banding }}</small>@endif</b><span class="redup">{{ $nama }}</span>@include('threatwatch::ikon', ['nama' => 'tuju'])</a>
  @endforeach
</div>

<section class="kartu">
  <div class="kartu-kepala"><h2>Status perlindungan</h2></div>
  <ul class="status" data-angka="status">
    @foreach ($status as [$keadaan, $judul, $penjelasan, $alamat, $tautan])
      <li class="{{ $keadaan }}"><span class="bulat">@include('threatwatch::ikon', ['nama' => $keadaan === 'baik' ? 'centang' : 'seru'])</span>
        <div><b>{{ $judul }}</b><p>{{ $penjelasan }} @if ($alamat)<a href="{{ $alamat }}">{{ $tautan }}</a>@endif</p>
          @if ($tautan && ! $alamat)<form method="post" action="{{ route('threatwatch.htaccess') }}">@csrf<button class="mini">{{ $tautan }}</button></form>@endif</div></li>
    @endforeach
  </ul>
</section>

<div class="dua">
  <section class="kartu">
    <div class="kartu-kepala"><h2>7 hari terakhir</h2><div class="legenda"><span><i class="s1"></i>Serangan</span><span><i class="s2"></i>Login gagal</span></div></div>
    <div class="kartu-isi">
      <div class="grafik" data-angka="grafik" role="group" aria-label="Serangan dan login gagal per hari">
        <div class="sumbu" aria-hidden="true">@for ($i = 0; $i <= 4; $i++)<span style="bottom:{{ $i * 25 }}%">{{ $n($i * $langkah) }}</span>@endfor</div>
        <div class="bidang">
          @for ($i = 1; $i <= 4; $i++)<hr style="bottom:{{ $i * 25 }}%">@endfor
          @foreach ($hari as $h)
            @php($nama = $h['tanggal']->locale('id')->translatedFormat('l, j F'))
            <div class="hari" tabindex="0" aria-label="{{ $nama }}: {{ $h['serangan'] }} serangan, {{ $h['login_gagal'] }} login gagal">
              <div class="batang s1" style="height:{{ round($h['serangan'] / $atas * 100, 2) }}%"></div>
              <div class="batang s2" style="height:{{ round($h['login_gagal'] / $atas * 100, 2) }}%"></div>
              <div class="balon" aria-hidden="true"><b>{{ $nama }}</b>{{ $h['serangan'] }} serangan<br>{{ $h['login_gagal'] }} login gagal</div>
            </div>
          @endforeach
        </div>
        <div class="tanggal" aria-hidden="true">@foreach ($hari as $h)<span>{{ $h['tanggal']->format('j') }}<span class="lega"> {{ $h['tanggal']->locale('id')->translatedFormat('M') }}</span></span>@endforeach</div>
      </div>
      <details class="tabel">
        <summary class="kecil">Lihat sebagai tabel</summary>
        <table class="ramping" data-angka="tabel">
          <thead><tr><th>Tanggal</th><th class="kanan">Serangan</th><th class="kanan">Login gagal</th></tr></thead>
          <tbody>@foreach ($hari->reverse() as $h)<tr><td>{{ $h['tanggal']->locale('id')->translatedFormat('l, j F') }}</td><td class="kanan mono">{{ $h['serangan'] }}</td><td class="kanan mono">{{ $h['login_gagal'] }}</td></tr>@endforeach</tbody>
        </table>
      </details>
    </div>
  </section>

  <section class="kartu" data-angka="teratas">
    <div class="kartu-kepala"><h2>IP paling sering menyerang</h2><span class="redup kecil">7 hari</span></div>
    @if ($teratas->isEmpty())
      <p class="kosong">@include('threatwatch::ikon', ['nama' => 'perisai'])<b>Belum ada serangan</b>IP yang menyerang atau menebak sandi akan muncul di sini.</p>
    @else
      <table class="ramping teratas">
        <colgroup><col><col class="l-kali"><col class="l-tanggal"><col class="l-aksi"></colgroup>
        <thead><tr><th>IP</th><th class="kanan">Kali</th><th>Terakhir</th><th><span class="sembunyi">Tindakan</span></th></tr></thead>
        <tbody>
          @foreach ($teratas as $k)
            <tr>
              <td class="s-ip">@include('threatwatch::alamat-ip', ['negara' => $k->negara, 'merah' => isset($terblokir[$k->jaring])])</td>
              <td class="kanan mono s-status">{{ $n($k->n) }}</td>
              <td class="mono redup s-waktu">{{ Tampilan::waktu($k->waktu) }}</td>
              <td class="s-aksi"><div class="aksi">@include('threatwatch::tombol-blokir', ['alasan' => $k->aturan ?? ($k->login ? 'Tebak password login' : 'Menyerang lagi setelah diblokir')])</div></td>
            </tr>
          @endforeach
        </tbody>
      </table>
    @endif
  </section>
</div>

{{-- Yang dihitung sama dengan "mencurigakan" di menu samping. --}}
<section class="kartu" data-angka="negara">
  <div class="kartu-kepala"><h2>Negara asal serangan</h2><span class="redup kecil">7 hari</span></div>
  @if ($asalNegara->isEmpty())
    <p class="kosong">@include('threatwatch::ikon', ['nama' => 'perisai'])<b>Belum ada serangan</b>Negara asal IP yang menyerang atau menebak sandi akan muncul di sini.</p>
  @elseif ($asalNegara->every(fn ($k) => ! Tampilan::negara($k->negara)))
    <p class="kosong">@include('threatwatch::ikon', ['nama' => 'bumi'])<b>Negaranya tidak diketahui</b>Negara sebuah IP dibaca dari Cloudflare, dan pengunjung situs ini tidak datang lewat sana.</p>
  @else
    <ol class="negara" style="--baris:{{ (int) ceil($sepuluh->count() / 2) }}">
      @foreach ($sepuluh as $k)
        <li>{{ Tampilan::bendera($k->negara) }}<span class="satu">{{ Tampilan::negara($k->negara) ?? 'Tidak diketahui' }}</span><b>{{ $n($k->n) }}</b><small class="redup">{{ $n($k->ip) }} IP</small><i style="--isi:{{ round($k->n / $sepuluh->first()->n * 100, 1) }}%"></i></li>
      @endforeach
    </ol>
    @if ($negaraLain->isNotEmpty())<p class="redup kecil catatan">{{ $negaraLain->count() }} negara lain: {{ $n($negaraLain->sum('n')) }} kali.</p>@endif
  @endif
</section>
