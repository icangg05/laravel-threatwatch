@extends('threatwatch::rangka')
@section('judul', 'Pengaturan')
@php
  $isi = fn ($k) => old($k, is_array($a[$k]) ? implode("\n", $a[$k]) : $a[$k]);
  $pilihLama = array_filter($lama, fn ($d) => $d > 0, ARRAY_FILTER_USE_KEY);
  $kecuali = old('mode') === null ? $a['negara_kecuali'] : (array) old('negara_kecuali');
  $negara = Threatwatch\Tampilan::semuaNegara();
  asort($negara);
@endphp

@section('aksi')
  <span class="redup kecil"><i class="bintang">*</i> wajib diisi</span><button class="utama" form="tw-aturan">Simpan</button>
@endsection

@section('isi')
  <div class="tata-atur">
    <form id="tw-aturan" method="post" action="{{ route('threatwatch.pengaturan.simpan') }}">
      @csrf
      <fieldset class="kartu">
        <legend class="kartu-kepala"><span class="nama">Mode</span></legend>
        <div class="kartu-isi mode">
          <label><input type="radio" name="mode" value="pantau" required @checked($isi('mode') === 'pantau')><b>Pantau</b><span>Serangan dicatat dan diusulkan untuk diblokir. Pakai seminggu pertama, untuk melihat apakah ada pengunjung biasa yang salah terdeteksi.</span></label>
          <label><input type="radio" name="mode" value="lindungi" required @checked($isi('mode') === 'lindungi')><b>Lindungi</b><span>Permintaan yang menyerang langsung ditolak, dan IP yang mengulanginya diblokir.</span></label>
        </div>
      </fieldset>

      <section class="kartu">
        <div class="kartu-kepala"><h2>Login</h2><span class="redup kecil">Berlaku di kedua mode</span></div>
        <div class="kartu-isi isian-dua">
          <label class="isian"><span class="nama">Salah sandi dalam 1 jam</span><input type="number" name="gagal_login" min="3" max="100" required value="{{ $isi('gagal_login') }}"><small>Setelah sekian kali, IP-nya diblokir di seluruh situs.</small></label>
          <div class="isian"><label class="nama" for="tw-lama-login">Lama blokir</label><select id="tw-lama-login" name="lama_blokir_login" required>@foreach ($pilihLama as $d => $n)<option value="{{ $d }}" @selected((int) $isi('lama_blokir_login') === $d)>{{ $n }}</option>@endforeach</select><small>Untuk blokir pertama, karena salah sandi atau nama terlarang.</small></div>
          <label class="isian"><span class="nama">Gagal login ke satu akun dalam 1 jam</span><input type="number" name="gagal_akun" min="0" max="1000" required value="{{ $isi('gagal_akun') }}"><small>Untuk penebak sandi yang berganti-ganti IP. Dihitung bila datang dari minimal {{ Threatwatch\PenjagaAkun::MIN_JARINGAN }} jaringan. 0 = mati.</small></label>
          <div class="isian"><span class="nama">Selama akunnya ditebak</span><small>Hanya perangkat dan jaringan yang pernah berhasil login yang bisa masuk. Dari perangkat baru, masuk dulu ke dasbor ini, lalu ke aplikasinya.</small></div>
          <label class="isian lebar"><span class="nama">Nama terlarang</span><textarea class="mono" name="nama_terlarang" rows="4" spellcheck="false">{{ $isi('nama_terlarang') }}</textarea><small>Satu nama per baris. Mencoba login dengan nama ini, juga sebagai email seperti admin@gmail.com, langsung diblokir, kecuali memang ada akun yang memakainya.</small></label>
        </div>
      </section>

      <section class="kartu">
        <div class="kartu-kepala"><h2>Serangan</h2></div>
        <div class="kartu-isi isian-dua">
          <label class="isian"><span class="nama">Serangan dalam 1 jam</span><input type="number" name="serangan" min="1" max="100" required value="{{ $isi('serangan') }}"><small>IP diblokir setelah menyerang sebanyak ini. Serangan yang sama dan berulang tetap dihitung setiap kali.</small></label>
          <div class="isian"><label class="nama" for="tw-lama">Lama blokir</label><select id="tw-lama" name="lama_blokir" required>@foreach ($pilihLama as $d => $n)<option value="{{ $d }}" @selected((int) $isi('lama_blokir') === $d)>{{ $n }}</option>@endforeach</select><small>Untuk blokir pertama, karena serangan atau banyak 404.</small></div>
          <label class="isian"><span class="nama">Alamat 404 berbeda dalam 1 menit</span><input type="number" name="banyak_404" min="10" max="1000" required value="{{ $isi('banyak_404') }}"><small>Tanda pemindai yang menebak-nebak alamat. Gambar, CSS, dan skrip yang hilang tidak dihitung.</small></label>
          <label class="isian"><span class="nama">Permintaan per menit</span><input type="number" name="permintaan_per_menit" min="60" max="10000" required value="{{ $isi('permintaan_per_menit') }}"><small>Lebih dari ini ditahan sampai menit berikutnya, tidak diblokir.</small></label>
        </div>
        <div class="daftar-pilihan">
          <div><label><input type="checkbox" name="bertingkat" value="1" @checked(old('mode') === null ? $a['bertingkat'] : old('bertingkat'))><b>Hukuman bertingkat</b><span>IP yang berulah lagi setelah blokirnya habis diblokir lebih lama. Karena serangan: 7 hari pada blokir kedua, lalu 30 hari pada blokir berikutnya. Karena login: 6 jam, lalu 1 hari. Bila Lama blokir yang Anda pilih lebih panjang, pilihan Anda yang berlaku. Hitungan blokir dimulai lagi dari pertama setelah Anda melepas IP itu, atau setelah IP itu tidak diblokir selama 90 hari (untuk login 7 hari).</span></label></div>
        </div>
      </section>

      <section class="kartu">
        <div class="kartu-kepala"><h2>Link terlarang</h2><span class="redup kecil">Diblokir sejak percobaan pertama</span></div>
        <div class="kartu-isi isian-dua">
          <label class="isian lebar"><span class="nama">Daftar link</span><textarea class="mono" name="link_terlarang" rows="6" spellcheck="false" placeholder="Contoh: */wp-admin*">{{ $isi('link_terlarang') }}</textarea><small>Satu link per baris. Tanda * berarti apa saja: /wp-admin* untuk semua yang berawalan itu, */wp-admin* juga di dalam folder lain. Hanya berlaku bila halamannya memang tidak ada. Selama daftarnya kosong, aturan ini tidak aktif.</small></label>
          <div class="isian"><label class="nama" for="tw-lama-link">Lama blokir</label><select id="tw-lama-link" name="lama_blokir_link" required>@foreach ($pilihLama as $d => $n)<option value="{{ $d }}" @selected((int) $isi('lama_blokir_link') === $d)>{{ $n }}</option>@endforeach</select><small>Untuk blokir pertama. Berikutnya mengikuti Hukuman bertingkat.</small></div>
          <div class="isian"><span class="nama">Tetap memakai batas Serangan</span><small>Jaringan yang pernah berhasil login. Begitu juga gambar, CSS, skrip, dan dokumen di wp-content/uploads, kecuali akhirannya ditulis di daftar.</small></div>
        </div>
      </section>

      <section class="kartu" id="luar-negeri">
        <div class="kartu-kepala"><h2>Luar negeri</h2><span class="redup kecil">{{ $negaraAnda ? 'Anda terbaca dari ' . Threatwatch\Tampilan::negara($negaraAnda) : 'Negara tidak terbaca' }}</span></div>
        @unless ($negaraAnda)<div class="kartu-isi"><p class="kabar">Negara pengunjung dibaca dari Cloudflare, dan Anda tidak datang lewat sana. Aturan ini hanya bekerja untuk pengunjung yang lewat Cloudflare.</p></div>@endunless
        <div class="daftar-pilihan">
          <div><label><input type="checkbox" name="luar_negeri" value="1" @checked(old('mode') === null ? $a['luar_negeri'] : old('luar_negeri'))><b>Blokir sejak kejadian pertama</b><span>Bila bukan dari negara yang dikecualikan di bawah, satu serangan atau satu kali gagal login sudah cukup untuk memblokir IP-nya. Kunjungan biasa dari luar negeri tetap boleh, dan perayap asli seperti Google dan Bing tidak diblokir.</span></label></div>
        </div>
        <div class="kartu-isi isian-dua">
          <div class="isian lebar">
            <span class="nama" id="tw-negara-judul">Negara yang dikecualikan</span>
            <ul class="keping-negara" data-negara aria-labelledby="tw-negara-judul" data-bendera="{{ route('threatwatch.bendera', 'XX') }}">
              @foreach ($kecuali as $kode)
                @continue(! isset($negara[$kode]))
                <li><input type="hidden" name="negara_kecuali[]" value="{{ $kode }}">{{ Threatwatch\Tampilan::bendera($kode) }}<span>{{ $negara[$kode] }}</span><button type="button" class="polos" data-hapus-negara aria-label="Hapus {{ $negara[$kode] }}" title="Hapus">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></li>
              @endforeach
            </ul>
            <small>Tetap memakai batas Login dan Serangan di atas. Bila ada pengguna yang login dari luar negeri, tambahkan dulu negaranya.</small>
          </div>
          <div class="isian"><label class="nama" for="tw-negara">Tambah negara</label><select id="tw-negara" name="negara_tambah" data-judul="Pilih negara" data-tambah-negara><option value=""></option>@foreach ($negara as $kode => $nama)<option value="{{ $kode }}">{{ $nama }}</option>@endforeach</select></div>
          <div class="isian"><label class="nama" for="tw-lama-luar">Lama blokir</label><select id="tw-lama-luar" name="lama_blokir_luar" required>@foreach ($pilihLama as $d => $n)<option value="{{ $d }}" @selected((int) $isi('lama_blokir_luar') === $d)>{{ $n }}</option>@endforeach</select><small>Untuk blokir pertama. Berikutnya mengikuti Hukuman bertingkat.</small></div>
        </div>
      </section>

      <section class="kartu">
        <div class="kartu-kepala"><h2>Dasbor</h2></div>
        <div class="kartu-isi isian-dua">
          <div class="isian"><label class="nama" for="tw-lama-ingat">Lama "Ingat saya"</label><select id="tw-lama-ingat" name="lama_ingat" required>@foreach (Threatwatch\Ingatan::LAMA as $d => $n)<option value="{{ $d }}" @selected((int) $isi('lama_ingat') === $d)>{{ $n }}</option>@endforeach</select><small>Bila dicentang saat masuk, perangkat itu tidak perlu login lagi selama ini. Mengganti sandi membatalkannya di semua perangkat lain.</small></div>
        </div>
        <div class="daftar-pilihan">
          <div><label><input type="checkbox" name="langsung" value="1" @checked(old('mode') === null ? $a['langsung'] : old('langsung'))><b>Perbarui data otomatis</b><span>Isi Beranda, angka di halaman Blokir, serta angka dan grafik di menu samping diperbarui setiap 5 detik tanpa memuat ulang halaman. Selama tab dasbor tidak dibuka, pembaruannya dijeda. Daftar di Log Keamanan diatur dengan tombol Jeda di halaman itu.</span></label></div>
        </div>
      </section>
    </form>

    <div>
      <section class="kartu">
        <div class="kartu-kepala"><h2><label for="tw-putih">Daftar putih</label></h2></div>
        <div class="kartu-isi isian"><textarea id="tw-putih" class="mono" name="daftar_putih" form="tw-aturan" rows="4" spellcheck="false" placeholder="203.0.113.7&#10;198.51.100.0/24">{{ $isi('daftar_putih') }}</textarea><small>Satu IP atau rentang per baris. Tidak diperiksa dan tidak pernah diblokir. Isi hanya IP tetap, bukan IP internet yang berganti-ganti.</small></div>
      </section>

      <section class="kartu" id="link">
        <div class="kartu-kepala"><h2><label for="tw-link">Link login</label></h2></div>
        <div class="kartu-isi formulir">
          <div class="isian">
            <span class="sandi"><input id="tw-link" value="{{ \Threatwatch\TautanMasuk::alamat() }}" readonly spellcheck="false"><button type="button" class="polos" data-salin="tw-link" aria-label="Salin link login" title="Salin">@include('threatwatch::ikon', ['nama' => 'salin'])@include('threatwatch::ikon', ['nama' => 'centang'])</button></span>
            <small>Halaman login hanya terbuka lewat link ini. Alamat lain menjawab 404. Simpan di bookmark, dan jangan dibagikan.</small>
          </div>
          <div class="aksi"><button type="button" data-dialog="dialog-link">Buat link baru</button></div>
        </div>
      </section>

      <section class="kartu" id="perangkat">
        <div class="kartu-kepala"><h2>Perangkat</h2></div>
        <div class="kartu-isi formulir">
          <p class="redup kecil">Keluar dari dasbor ini di semua ponsel dan komputer lain, termasuk yang memakai "Ingat saya". Perangkat yang sedang Anda pakai tetap masuk.</p>
          <div class="aksi"><button type="button" data-dialog="dialog-perangkat">Keluarkan semua perangkat</button></div>
        </div>
      </section>

      <form class="kartu" id="sandi" method="post" action="{{ route('threatwatch.sandi') }}">
        @csrf
        <div class="kartu-kepala"><h2>Sandi dasbor</h2></div>
        <div class="kartu-isi formulir">
          <input type="hidden" name="username" value="{{ \Threatwatch\Akun::aktif()->username }}" autocomplete="username">
          @include('threatwatch::sandi', ['nama' => 'sandi_sekarang', 'label' => 'Sandi sekarang', 'otomatis' => 'current-password'])
          @include('threatwatch::sandi', ['nama' => 'sandi_baru', 'label' => 'Sandi baru', 'otomatis' => 'new-password', 'baru' => true, 'catatan' => 'Minimal 12 karakter.'])
          @include('threatwatch::sandi', ['nama' => 'sandi_baru_confirmation', 'label' => 'Ulangi sandi baru', 'otomatis' => 'new-password', 'baru' => true])
          <small class="redup" data-kabar-sandi role="status"></small>
          <div class="aksi"><button type="button" data-buat-sandi>@include('threatwatch::ikon', ['nama' => 'kunci'])Buat sandi acak</button><button>Ganti sandi</button></div>
        </div>
      </form>
    </div>
  </div>
@endsection

@section('dialog')
  <dialog id="dialog-link" aria-labelledby="tw-judul-link">
    <div class="dialog-kepala"><h2 id="tw-judul-link">Buat link login baru?</h2><button type="button" class="polos" data-tutup aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></div>
    <form class="formulir" method="post" action="{{ route('threatwatch.link') }}">
      @csrf
      <p class="redup">Link yang sekarang langsung tidak bisa dibuka lagi. Anda tetap masuk, dan link barunya tampil di halaman ini.</p>
      <div class="aksi"><button type="button" data-tutup>Batal</button><button class="utama">Buat link baru</button></div>
    </form>
  </dialog>
  <dialog id="dialog-perangkat" aria-labelledby="tw-judul-perangkat">
    <div class="dialog-kepala"><h2 id="tw-judul-perangkat">Keluarkan semua perangkat?</h2><button type="button" class="polos" data-tutup aria-label="Tutup">@include('threatwatch::ikon', ['nama' => 'tutup'])</button></div>
    <form class="formulir" method="post" action="{{ route('threatwatch.keluarkan-lain') }}">
      @csrf
      <p class="redup">Semua perangkat lain langsung keluar, dan untuk masuk lagi perlu link login dan sandinya. Perangkat ini tetap masuk. Bila sandinya mungkin diketahui orang lain, ganti juga sandinya.</p>
      <div class="aksi"><button type="button" data-tutup>Batal</button><button class="bahaya">Keluarkan semua</button></div>
    </form>
  </dialog>
@endsection
