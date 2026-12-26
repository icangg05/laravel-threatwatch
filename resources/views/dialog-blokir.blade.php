<dialog id="dialog-blokir" aria-labelledby="tw-judul-dialog" data-pemilik="{{ route('threatwatch.pemilik-ip') }}">
  <form method="post" action="{{ route('threatwatch.blokir.simpan') }}">
    @csrf
    <h2 id="tw-judul-dialog">Blokir IP</h2>
    <label class="isian">Alamat IP
      <input name="ip" required autocomplete="off" spellcheck="false" inputmode="text" placeholder="mis. 203.0.113.7">
    </label>
    <p class="kecil"><button type="button" class="kecil-tombol" data-periksa>Siapa pemiliknya?</button> <span data-pemilik role="status"></span></p>
    <label class="isian">Alasan
      <select id="tw-pilih-alasan" name="alasan">
        @foreach ($pilihanAlasan as $a)<option>{{ $a }}</option>@endforeach
        <option value="">Tulis sendiri…</option>
      </select>
      <input id="tw-tulis-alasan" name="alasan" maxlength="100" required hidden disabled aria-label="Alasan">
    </label>
    <label class="isian">Lama
      <select name="lama">
        @foreach ($lama as $detik => $nama)<option value="{{ $detik }}" @selected($detik === 172800)>{{ $nama }}</option>@endforeach
      </select>
    </label>
    <div class="aksi"><button type="button" data-tutup>Batal</button><button class="utama">Blokir</button></div>
  </form>
</dialog>
