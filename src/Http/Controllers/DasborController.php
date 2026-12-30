<?php

namespace Threatwatch\Http\Controllers;

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Arr;
use Illuminate\Support\Collection;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;
use Symfony\Component\HttpFoundation\IpUtils;
use Threatwatch\Akun;
use Threatwatch\AlamatIp;
use Threatwatch\BotResmi;
use Threatwatch\DaftarBlokir;
use Threatwatch\Detektor;
use Threatwatch\Ekspor;
use Threatwatch\Htaccess;
use Threatwatch\Ingatan;
use Threatwatch\LinkTerlarang;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;
use Threatwatch\Notifikasi;
use Threatwatch\PemilikIp;
use Threatwatch\Pembaru;
use Threatwatch\Pemeriksa;
use Threatwatch\Pengaturan;
use Threatwatch\Tampilan;
use Threatwatch\Telegram;
use Threatwatch\Threatwatch;

final class DasborController
{
  /** Lama blokir di dasbor: detik => tulisan. 0 = permanen. */
  public const LAMA = [
    3600 => '1 jam', 21600 => '6 jam', 86400 => '1 hari', 172800 => '2 hari', 432000 => '5 hari',
    864000 => '10 hari', 2592000 => '30 hari', 0 => 'Permanen',
  ];

  /** Isi kolom terakhir di Log Keamanan (tombol-blokir.blade.php) sebagai saringan: kunci => [nama, keterangan]. */
  private const KEADAAN = [
    'diblokir' => ['Diblokir', 'ditolak sekarang'],
    'belum' => ['Belum diblokir', 'tombol Blokir'],
    'pernah' => ['Pernah diblokir', 'tombol Blokir lagi'],
    'anda' => ['Anda', 'IP Anda sekarang'],
    'perayap' => ['Perayap asli', 'Google, Bing, dll.'],
  ];

  private const SARINGAN = ['jenis', 'status', 'keadaan', 'cari', 'tanggal'];

  private const PER_HALAMAN = 50;

  /** Saringan "Sedang diblokir": sumber blokirnya, atau yang permanen. */
  private const ASAL = ['otomatis', 'login', 'manual', 'permanen'];

  /** IP yang ditindak dalam sekali jalan dari halaman Blokir dan Log Keamanan. */
  public const MAKS_MASSAL = 500;

  /** Isian tindakan massal: nomor baris yang dicentang, atau semua yang cocok dengan saringannya sampai nomor terbaru ini. */
  private const PILIHAN_MASSAL = [
    'semua' => 'boolean',
    'terbaru' => 'required_if:semua,1|integer',
    'id' => 'required_without:semua|array|max:' . self::MAKS_MASSAL,
    'id.*' => 'integer',
  ];

  public function __construct(private DaftarBlokir $daftar, private Pengaturan $aturan, private BotResmi $bot) {}

  public function ringkasan(Request $request)
  {
    $this->daftar->selaraskan();

    return $this->tampil('ringkasan', $this->isiRingkasan($request) + ['ipAnda' => AlamatIp::dari($request)]);
  }

  /** Angka yang menyegar sendiri di layar (dasbor.js): menu samping, ditambah angka di halaman yang sedang dibuka. */
  public function angka(Request $request): Response
  {
    // Pesan "berhasil disimpan" milik halaman yang sedang dimuat tidak boleh ikut terpakai oleh permintaan ini.
    $request->session()->reflash();
    if (! $this->aturan->ambil('langsung')) {
      return response()->noContent(); // dimatikan dari tab lain
    }
    $halaman = $request->query('halaman');

    return response()->view('threatwatch::angka', $this->isian((string) $halaman, match ($halaman) {
      'ringkasan' => $this->isiRingkasan($request),
      'blokir' => ['aktif' => Blokir::aktif()->get(['id', 'sampai', 'sumber']), 'usulan' => $this->usulan()],
      default => [],
    }))->header('Cache-Control', 'no-store, private');
  }

  private function isiRingkasan(Request $request): array
  {
    $zona = config('threatwatch.zona_waktu');
    $hari = collect(range(6, 0))->map(function (int $lalu) use ($zona) {
      $awal = now($zona)->startOfDay()->subDays($lalu);
      $jumlah = Kunjungan::whereBetween('waktu', [$awal->copy()->setTimezone(config('app.timezone')), $awal->copy()->endOfDay()->setTimezone(config('app.timezone'))])
        ->whereIn('jenis', ['serangan', 'login_gagal', 'tidak_ada'])->selectRaw('jenis, count(*) as n')->groupBy('jenis')->pluck('n', 'jenis');

      return ['tanggal' => $awal, 'serangan' => (int) ($jumlah['serangan'] ?? 0), 'login_gagal' => (int) ($jumlah['login_gagal'] ?? 0), 'tidak_ada' => (int) ($jumlah['tidak_ada'] ?? 0)];
    });

    return [
      'hari' => $hari,
      'jumlahBlokir' => Blokir::aktif()->count(),
      'usulan' => $this->usulan(),
      'asalNegara' => Kunjungan::whereIn('jenis', Kunjungan::MENCURIGAKAN)->where('waktu', '>=', now()->subDays(7))
        ->selectRaw('negara, count(*) as n, count(distinct jaring) as ip')->groupBy('negara')->orderByDesc('n')->orderBy('negara')->get(),
      'teratas' => $teratas = Kunjungan::whereIn('jenis', Kunjungan::MENCURIGAKAN)->where('waktu', '>=', now()->subDays(7))
        ->selectRaw("jaring, max(ip) as ip, max(negara) as negara, max(waktu) as waktu, count(*) as n, max(case when jenis = 'serangan' then aturan end) as aturan, max(case when jenis = 'login_gagal' then 1 else 0 end) as login")
        ->groupBy('jaring')->orderByDesc('n')->limit(8)->get(),
      ...$this->riwayatBlokir($teratas),
      'aturan' => $this->aturan->semua(),
      'sandiAwal' => Akun::aktif()->sandi_awal,
      'htaccess' => Htaccess::keadaan($letak = Htaccess::letak($request)),
      'pemeriksaan' => Pemeriksa::hasil(),
      'berkasHtaccess' => basename($letak['folder']) . '/.htaccess',
      'bisaDitulis' => is_writable(is_dir(Threatwatch::folder('blokir')) ? Threatwatch::folder('blokir') : storage_path('framework')),
    ];
  }

  /** Pasang atau betulkan blok .htaccess di folder website. Letaknya sudah pasti, karena dibaca dari permintaan ini sendiri. */
  public function pasangHtaccess(Request $request, Htaccess $htaccess, Pemeriksa $pemeriksa): RedirectResponse
  {
    $letak = Htaccess::letak($request);
    $dariSini = $htaccess->tanya(); // bila situsnya bisa dibuka dari sini, hasilnya langsung dicoba
    $hasil = $htaccess->pasang($letak['folder'], $letak['akar']);
    $dariSini === null || $pemeriksa->perbaruiSitus();
    $pesan = Htaccess::pesan(basename($letak['folder']) . '/.htaccess', $hasil);

    return match (true) {
      ! in_array($hasil['hasil'], ['sama', 'ditambah', 'diperbarui'], true) => back()->withErrors(['htaccess' => $pesan]),
      $dariSini !== null && $htaccess->terbukti($dariSini) => back()->with('threatwatch', "$pesan Sudah diuji: IP yang diblokir ditolak Apache."),
      default => back()->with('threatwatch', $pesan),
    };
  }

  public function laluLintas(Request $request)
  {
    $saring = $request->validate($this->saringan() + ['halaman' => 'nullable|integer|min:1', 'sejak' => 'nullable|string|max:40']);

    $rentang = $this->rentang($saring['tanggal'] ?? null);
    $kunjungan = $this->disaring($saring, $rentang)->paginate(self::PER_HALAMAN, ['*'], 'halaman')
      ->withPath(route('threatwatch.lalu-lintas'))->appends(array_filter($request->only(self::SARINGAN)));
    if ($kunjungan->currentPage() > $kunjungan->lastPage()) {
      $request->session()->reflash(); // yang di halaman terakhir baru saja diblokir semua; kabarnya belum tampil

      return redirect($kunjungan->url($kunjungan->lastPage())); // atau catatan lamanya sudah dibuang
    }

    $terpakai = array_filter(array_intersect_key($saring, array_flip(self::SARINGAN)));
    $riwayat = $this->riwayatBlokir($kunjungan->getCollection());
    $bisaDipilih = $this->bisaMassal(Kunjungan::whereIn('id', $kunjungan->modelKeys()))->distinct()->pluck('jaring', 'jaring')->diffKeys($riwayat['perayap']);
    // "Pilih semua": yang cocok dengan saringannya, juga yang ada di halaman lain.
    $cocok = $kunjungan->hasPages() ? $this->bisaMassal($this->disaring($saring, $rentang))->reorder()->toBase()->selectRaw('count(distinct jaring) as jumlah, max(id) as terbaru')->first() : null;
    $potongan = [
      'html' => view('threatwatch::baris-kunjungan', compact('kunjungan', 'bisaDipilih') + $riwayat + ['jaringAnda' => $this->jaringAnda()])->render(),
      'cocok' => view('threatwatch::pilih-cocok', compact('cocok') + ['diHalaman' => $bisaDipilih->count(), 'saring' => $terpakai])->render(),
      'nomor' => view('threatwatch::nomor-halaman', ['daftar' => $kunjungan])->render(),
      'jenis' => view('threatwatch::saring-jenis', ['saring' => $terpakai, 'jumlah' => $this->disaring(['jenis' => null] + $saring, $rentang)->reorder()
        ->groupBy('jenis')->selectRaw('jenis, count(*) as n')->pluck('n', 'jenis')])->render(),
    ];
    // Berubah bila ada catatan baru, dan juga bila IP di baris yang sudah tampil diblokir atau dilepas.
    $terakhir = md5(implode($potongan));

    if (isset($saring['sejak'])) {
      $request->session()->reflash(); // lihat angka()

      return response()->json(compact('terakhir') + ($saring['sejak'] === $terakhir ? [] : $potongan + ['jumlah' => $kunjungan->total()]));
    }

    return $this->tampil('lalu-lintas', compact('kunjungan', 'potongan', 'terakhir') + [
      'saring' => $terpakai,
      'daftarStatus' => $this->disaring(['status' => null] + $saring, $rentang)->reorder()->distinct()->pluck('status')->push((int) ($saring['status'] ?? 0))->filter()->unique()->sort(),
      'daftarKeadaan' => self::KEADAAN,
      'rentang' => $rentang,
      'hariIni' => $hariIni = CarbonImmutable::now(config('threatwatch.zona_waktu'))->startOfDay(),
      'awal' => $kunjungan->onFirstPage() && (! $rentang || $rentang[1]->gte($hariIni)),
    ]);
  }

  /**
   * Memblokir banyak IP sekaligus dari Log Keamanan: baris yang dicentang, atau (semua=1) semua yang cocok dengan saringannya.
   * Alasannya menurut catatan terbaru tiap IP di antara yang dipilih, sama seperti tombol Blokir di barisnya.
   */
  public function blokirTercatat(Request $request): RedirectResponse
  {
    $data = $request->validate(['lama' => ['required', Rule::in(array_keys(self::LAMA))]] + self::PILIHAN_MASSAL + $this->saringan(), $this->galatMassal(), ['lama' => 'lama blokir']);

    // Yang tercatat setelah halamannya dibuka belum dilihat admin, jadi tidak ikut.
    $catatan = $this->bisaMassal($request->boolean('semua')
      ? $this->disaring($data, $this->rentang($data['tanggal'] ?? null))->where('id', '<=', $data['terbaru'])
      : Kunjungan::whereIn('id', $data['id'] ?? []));
    $dipilih = Kunjungan::whereIn('id', $catatan->reorder()->groupBy('jaring')->selectRaw('max(id) as akhir')->orderByDesc('akhir')->limit(self::MAKS_MASSAL)->pluck('akhir'))->orderBy('id')->get();
    // Hanya yang mengaku perayap yang diperiksa lewat DNS: satu pemeriksaan bisa beberapa detik, dan ini bisa ratusan IP.
    $mengaku = $this->mengakuPerayap($dipilih->pluck('jaring'))->distinct()->pluck('jaring', 'jaring');
    $detik = (int) $data['lama'] ?: null;

    return $this->berurutan($dipilih, fn (Kunjungan $k) => $this->daftar->blokir($k->ip, $detik, $k->alasanBlokir() ?: 'Dipilih di Log Keamanan', 'manual', $this->pengguna(), ! isset($mengaku[$k->jaring])),
      fn (int $n) => $this->kabarDiblokir($n, $detik));
  }

  /**
   * Catatan yang IP-nya boleh ikut tindakan massal. Yang pernah berhasil login tidak ikut: rekan yang salah mengetik sandinya juga
   * tercatat sebagai login gagal. Bila memang perlu, IP itu diblokir dari tombol di barisnya.
   */
  private function bisaMassal(Builder $q): Builder
  {
    return $q->where('jaring', '!=', $this->jaringAnda())
      ->whereNotIn('jaring', Blokir::aktif()->select('jaring'))
      ->whereNotIn('jaring', Kunjungan::where('jenis', 'login_berhasil')->select('jaring'));
  }

  /** Catatan yang sedang disaring, sebagai berkas JSON: semuanya, atau sekian yang terbaru. */
  public function unduh(Request $request, Ekspor $ekspor): Response
  {
    $saring = $request->validate($this->saringan());
    $rentang = $this->rentang($saring['tanggal'] ?? null);
    $kueri = $this->disaring($saring, $rentang);
    $ada = $kueri->clone()->count();
    $banyak = (int) ($request->validate(
      ['banyak' => "nullable|integer|min:1|max:$ada"],
      ['banyak.max' => 'Yang cocok hanya ' . number_format($ada, 0, ',', '.') . ' catatan, jadi tidak bisa mengunduh lebih dari itu.'],
      ['banyak' => 'jumlah catatan'],
    )['banyak'] ?? 0) ?: null;
    $hari = $rentang ? array_unique([$rentang[0]->toDateString(), $rentang[1]->toDateString()]) : ['semua'];
    $isi = $ekspor->json($kueri, ['tanggal' => implode(' s.d. ', $hari), 'jenis' => $saring['jenis'] ?? 'semua', 'status' => $saring['status'] ?? 'semua', 'keadaan' => $saring['keadaan'] ?? 'semua', 'cari' => $saring['cari'] ?? ''], $banyak);

    return $ekspor->unduhan($isi, implode('-', array_filter([$saring['jenis'] ?? '', $saring['status'] ?? '', $saring['keadaan'] ?? '', ...$hari, $banyak ? "$banyak-terbaru" : ''])));
  }

  public function blokir(Request $request)
  {
    $this->daftar->selaraskan();
    $saring = array_filter($request->validate($this->saringanBlokir() + ['halaman' => 'nullable|integer|min:1']));

    $kueri = $this->blokirDisaring($saring)->orderByDesc('id');
    $daftar = $kueri->clone()->paginate(self::PER_HALAMAN, ['*'], 'halaman')->withPath(route('threatwatch.blokir'))->appends(Arr::except($saring, 'halaman'));
    if ($daftar->currentPage() > $daftar->lastPage()) {
      $request->session()->reflash(); // yang di halaman terakhir baru saja dilepas semua; kabarnya belum tampil

      return redirect($daftar->url($daftar->lastPage()));
    }
    // "Pilih semua": yang cocok dengan saringannya, juga yang ada di halaman lain.
    $cocok = $daftar->hasPages() ? $kueri->limit(self::MAKS_MASSAL)->get(['id', 'sampai']) : $daftar->getCollection();
    $usulan = $this->usulan();

    return $this->tampil('blokir', [
      'aktif' => Blokir::aktif()->get(['id', 'sampai', 'sumber']),
      'daftar' => $daftar,
      'saring' => Arr::except($saring, 'halaman'),
      'cocok' => ['jumlah' => $cocok->count(), 'permanen' => $cocok->whereNull('sampai')->count(), 'terbaru' => (int) $cocok->max('id')],
      'usulan' => $usulan,
      'negara' => Kunjungan::whereIn('jaring', $daftar->getCollection()->concat($usulan)->pluck('jaring')->unique())->whereNotNull('negara')
        ->groupBy('jaring')->selectRaw('jaring, max(negara) as negara')->pluck('negara', 'jaring'),
    ]);
  }

  private function saringanBlokir(): array
  {
    return ['asal' => ['nullable', Rule::in(self::ASAL)], 'cari' => 'nullable|string|max:100'];
  }

  /** Yang sedang diblokir menurut saringannya. Yang dicari: IP, alasan, siapa yang memblokir, atau nama negaranya. */
  private function blokirDisaring(array $saring): Builder
  {
    $asal = $saring['asal'] ?? null;

    return Blokir::aktif()
      ->when($asal === 'permanen', fn (Builder $q) => $q->whereNull('sampai'))
      ->when($asal && $asal !== 'permanen', fn (Builder $q) => $q->where('sumber', $asal))
      ->when(trim($saring['cari'] ?? ''), function (Builder $q, string $cari) {
        $mirip = '%' . addcslashes(Str::before($cari, '::/64'), '%_\\') . '%';
        $negara = Tampilan::kodeNegara($cari);
        $q->where(fn (Builder $q) => $q->whereLike('ip', $mirip)->orWhereLike('jaring', $mirip)->orWhereLike('alasan', $mirip)->orWhereLike('oleh', $mirip)
          ->when($negara, fn (Builder $q) => $q->orWhereIn('jaring', Kunjungan::whereIn('negara', $negara)->select('jaring'))));
      });
  }

  public function simpanBlokir(Request $request): RedirectResponse
  {
    $data = $request->validate([
      'ip' => 'required|ip',
      'lama' => ['required', Rule::in(array_keys(self::LAMA))],
      'alasan' => 'required|string|max:100',
    ], [], ['ip' => 'alamat IP', 'alasan' => 'alasan']);

    if (AlamatIp::jaring(AlamatIp::baku($data['ip'])) === $this->jaringAnda()) {
      return back()->withInput()->withErrors(['ip' => 'Itu IP yang sedang Anda pakai. Memblokirnya menutup situs ini bagi Anda sendiri.']);
    }

    $tolak = $this->daftar->blokir($data['ip'], (int) $data['lama'] ?: null, $data['alasan'], 'manual', $this->pengguna());

    return $tolak
      ? back()->withInput()->withErrors(['ip' => $tolak])
      : back()->with('threatwatch', "{$data['ip']} diblokir" . ($data['lama'] ? ' selama ' . self::LAMA[$data['lama']] : ' permanen') . '.');
  }

  public function permanen(int $id): RedirectResponse
  {
    $b = Blokir::aktif()->findOrFail($id);
    $tolak = $this->daftar->blokir($b->ip, null, $b->alasan, 'manual', $this->pengguna(), true);

    return $tolak ? back()->withErrors(['ip' => $tolak]) : back()->with('threatwatch', "{$b->nama()} diblokir permanen.");
  }

  /** Melepas blokir, atau mengabaikan usulan. */
  public function lepas(int $id): RedirectResponse
  {
    $b = Blokir::whereNull('dilepas_pada')->findOrFail($id);
    $this->daftar->lepas($b->ip, $this->pengguna());

    return back()->with('threatwatch', $b->usulan ? "Usulan untuk {$b->nama()} diabaikan." : "Blokir {$b->nama()} dilepas.");
  }

  /**
   * Satu tindakan untuk semua baris yang dicentang di halaman Blokir, atau (semua=1) untuk semua yang cocok dengan saringannya.
   * Yang ditolak tidak menghentikan sisanya.
   */
  public function massal(Request $request): RedirectResponse
  {
    $data = $request->validate([
      'tindakan' => 'required|in:permanen,lepas,blokir,abaikan',
      'lama' => ['required_if:tindakan,blokir', Rule::in(array_keys(self::LAMA))],
    ] + self::PILIHAN_MASSAL + $this->saringanBlokir(), $this->galatMassal(), ['lama' => 'lama blokir']);

    $tindakan = $data['tindakan'];
    $detik = $tindakan === 'blokir' ? (int) $data['lama'] ?: null : null;
    $dipilih = match (true) {
      in_array($tindakan, ['blokir', 'abaikan'], true) => Blokir::where('usulan', true)->whereNull('dilepas_pada')->whereIn('id', $data['id'] ?? [])->orderBy('id')->get(),
      // Yang diblokir setelah halamannya dibuka belum dilihat admin, jadi tidak ikut.
      $request->boolean('semua') => $this->blokirDisaring($data)->where('id', '<=', $data['terbaru'])->orderByDesc('id')->limit(self::MAKS_MASSAL)->get(),
      default => Blokir::aktif()->whereIn('id', $data['id'] ?? [])->orderBy('id')->get(),
    };
    if ($tindakan === 'permanen') {
      $dipilih = $dipilih->whereNotNull('sampai');
    }

    return $this->berurutan($dipilih, function (Blokir $b) use ($tindakan, $detik) {
      if (in_array($tindakan, ['lepas', 'abaikan'], true)) {
        $this->daftar->lepas($b->ip, $this->pengguna());

        return null;
      }

      return $b->jaring === $this->jaringAnda() ? 'Itu IP yang sedang Anda pakai.' : $this->daftar->blokir($b->ip, $detik, $b->alasan, 'manual', $this->pengguna(), true);
    }, fn (int $n) => match ($tindakan) {
      'lepas' => "Blokir $n IP dilepas.",
      'abaikan' => "$n usulan diabaikan.",
      default => $this->kabarDiblokir($n, $detik),
    });
  }

  private function galatMassal(): array
  {
    return ['id.required_without' => 'Belum ada IP yang dipilih.', 'id.max' => 'Paling banyak ' . self::MAKS_MASSAL . ' IP sekali jalan.'];
  }

  private function kabarDiblokir(int $n, ?int $detik): string
  {
    return "$n IP diblokir" . ($detik ? ' selama ' . self::LAMA[$detik] : ' permanen') . '.';
  }

  /**
   * Satu tindakan untuk banyak IP. Yang ditolak tidak menghentikan sisanya.
   *
   * @param  callable  $kerja  mengembalikan alasan penolakannya, atau null bila berhasil
   * @param  callable(int): string  $kabar
   */
  private function berurutan(Collection $dipilih, callable $kerja, callable $kabar): RedirectResponse
  {
    if ($dipilih->isEmpty()) {
      return back()->withErrors(['id' => 'Tidak ada yang berubah, karena IP yang dipilih sudah ditangani lebih dulu.']);
    }

    [$selesai, $galat] = [0, []];
    foreach ($dipilih as $b) {
      $tolak = $kerja($b);
      $tolak ? $galat[$tolak][] = AlamatIp::nama($b->ip) : $selesai++;
    }
    $kembali = back()->withErrors(collect($galat)->map(fn ($siapa, $alasan) => implode(', ', $siapa) . ": $alasan")->values()->all());

    return $selesai === 0 ? $kembali : $kembali->with('threatwatch', $kabar($selesai));
  }

  public function pengaturan()
  {
    return $this->tampil('pengaturan', ['a' => $this->aturan->semua(), 'negaraAnda' => AlamatIp::negara(request())]);
  }

  public function notifikasi(Telegram $telegram)
  {
    $a = $telegram->atur();

    return $this->tampil('notifikasi', [
      'siap' => $a['token'] !== '' && $a['tujuan'] !== '',
      'akhirToken' => substr($a['token'], -4),
      'tujuan' => $a['tujuan'],
      'jenis' => $a['jenis'],
      'keadaan' => Notifikasi::keadaan(),
    ]);
  }

  public function simpanPengaturan(Request $request): RedirectResponse
  {
    $lama = Rule::in(array_filter(array_keys(self::LAMA)));
    $negara = Rule::in(array_keys(Tampilan::semuaNegara()));
    // Tanpa JavaScript, negara yang dipilih belum menjadi keping dan terkirim terpisah.
    $kecuali = collect([...(array) $request->input('negara_kecuali'), $request->input('negara_tambah')])->filter(fn ($kode) => is_string($kode) && $kode !== '')->unique()->values()->all();
    $data = $request->merge(['negara_kecuali' => $kecuali])->validate([
      'mode' => 'required|in:pantau,lindungi',
      'serangan' => 'required|integer|between:1,100',
      'lama_blokir' => ['required', $lama],
      'bertingkat' => 'boolean',
      'langsung' => 'boolean',
      'lama_ingat' => ['required', Rule::in(array_keys(Ingatan::LAMA))],
      'banyak_404' => 'required|integer|between:10,1000',
      'permintaan_per_menit' => 'required|integer|between:60,10000',
      'gagal_login' => 'required|integer|between:3,100',
      'lama_blokir_login' => ['required', $lama],
      'nama_terlarang' => 'nullable|string|max:2000',
      'lama_blokir_link' => ['required', $lama],
      'link_terlarang' => ['nullable', 'string', 'max:5000', function ($isian, $nilai, $gagal) {
        foreach ($this->baris($nilai) as $link) {
          ($tolak = LinkTerlarang::tolak(LinkTerlarang::baku($link))) && $gagal($tolak);
        }
      }],
      'lama_blokir_luar' => ['required', $lama],
      'negara_kecuali.*' => [$negara],
      'luar_negeri' => ['boolean', function ($isian, $nilai, $gagal) use ($request, $kecuali) {
        $anda = AlamatIp::negara($request);
        match (true) {
          ! $nilai => null,
          $kecuali === [] => $gagal('Pilih minimal satu negara yang dikecualikan sebelum menyalakan aturan luar negeri.'),
          $anda !== null && ! in_array($anda, $kecuali, true) => $gagal('Anda sekarang terbaca dari ' . Tampilan::negara($anda) . ', jadi negara itu harus ikut dikecualikan.'),
          default => null,
        };
      }],
      'daftar_putih' => ['nullable', 'string', 'max:5000', function ($isian, $nilai, $gagal) {
        foreach ($this->baris($nilai) as $ip) {
          [$alamat, $awalan] = array_pad(explode('/', $ip, 2), 2, null);
          $maks = str_contains($alamat, ':') ? 128 : 32;
          if (! filter_var($alamat, FILTER_VALIDATE_IP) || ($awalan !== null && (! ctype_digit($awalan) || $awalan > $maks || $awalan < 8))) {
            $gagal("\"$ip\" bukan alamat IP atau rentang yang benar.");
          }
        }
      }],
    ], ['negara_kecuali.*.in' => 'Negara yang dipilih tidak dikenal.']);
    $data['negara_kecuali'] = $kecuali;

    foreach (['nama_terlarang', 'daftar_putih'] as $daftar) {
      $data[$daftar] = $this->baris($data[$daftar] ?? '')->all();
    }
    $data['link_terlarang'] = $this->baris($data['link_terlarang'] ?? '')->map(LinkTerlarang::baku(...))->unique()->values()->all();
    foreach (['serangan', 'lama_blokir', 'banyak_404', 'permintaan_per_menit', 'gagal_login', 'lama_blokir_login', 'lama_blokir_link', 'lama_blokir_luar', 'lama_ingat'] as $angka) {
      $data[$angka] = (int) $data[$angka];
    }
    foreach (['bertingkat', 'langsung', 'luar_negeri'] as $kotak) {
      $data[$kotak] = $request->boolean($kotak); // yang tidak dicentang tidak ikut terkirim
    }
    $modeLama = $this->aturan->ambil('mode');
    $this->aturan->simpan($data);
    if ($data['mode'] !== $modeLama) {
      app(Notifikasi::class)->pengaturan('Mode diganti ke ' . ucfirst($data['mode']), $data['mode'] === 'pantau'
        ? 'Serangan hanya dicatat dan diusulkan, tidak lagi diblokir sendiri.'
        : 'Serangan langsung ditolak, dan IP yang mengulanginya diblokir.', $this->pengguna() . ' dari ' . AlamatIp::dari($request));
    }

    // IP yang baru masuk daftar putih langsung dibebaskan.
    foreach ($data['daftar_putih'] === [] ? [] : Blokir::aktif()->pluck('ip') as $ip) {
      IpUtils::checkIp($ip, $data['daftar_putih']) && $this->daftar->lepas($ip, $this->pengguna());
    }

    return back()->with('threatwatch', 'Pengaturan disimpan dan langsung berlaku.');
  }

  /** Untuk ikon dan tautan "Cek pemilik IP": ringkasannya di panel Blokir, rinciannya di dialog Log Keamanan. */
  public function pemilikIp(Request $request, PemilikIp $pemilik): JsonResponse
  {
    $ip = AlamatIp::baku($request->validate(['ip' => 'required|ip'])['ip']);
    if (AlamatIp::lokal($ip)) {
      return response()->json(['pemilik' => 'IP lokal']);
    }

    $rincian = $pemilik->cari($ip);
    if ($rincian === null) {
      return response()->json(['pemilik' => 'Tidak bisa diperiksa sekarang'], 502);
    }
    $ringkas = array_unique(array_diff_key($rincian, ['rentang' => 0]));

    return response()->json(['pemilik' => implode(' · ', $ringkas) ?: 'Tidak diketahui', 'rincian' => (object) $rincian]);
  }

  /**
   * Tanggal yang dipilih di Log Keamanan, dalam zona waktu dasbor: [hari pertama, hari terakhir]. Kosong = hari ini,
   * "semua" = null.
   *
   * @return array{CarbonImmutable, CarbonImmutable}|null
   */
  private function rentang(?string $isi): ?array
  {
    if ($isi === 'semua') {
      return null;
    }

    $zona = config('threatwatch.zona_waktu');
    $hari = array_map(fn ($t) => CarbonImmutable::parse($t, $zona)->startOfDay(), $isi
      ? array_filter(explode('..', $isi), fn ($t) => checkdate((int) substr($t, 5, 2), (int) substr($t, 8, 2), (int) substr($t, 0, 4))) : []);
    sort($hari);
    $hari = $hari ?: [CarbonImmutable::now($zona)->startOfDay()];

    return [$hari[0], end($hari)];
  }

  /** Isian saringan Log Keamanan, juga untuk berkas unduhannya. */
  private function saringan(): array
  {
    return [
      'jenis' => ['nullable', Rule::in(array_keys(Kunjungan::JENIS))],
      'status' => 'nullable|integer|between:100,599',
      'keadaan' => ['nullable', Rule::in(array_keys(self::KEADAAN))],
      'cari' => 'nullable|string|max:100',
      'tanggal' => ['nullable', 'regex:/^(semua|\d{4}-\d{2}-\d{2}(\.\.\d{4}-\d{2}-\d{2})?)$/'],
    ];
  }

  /** @param array{CarbonImmutable, CarbonImmutable}|null $rentang */
  private function disaring(array $saring, ?array $rentang): Builder
  {
    return $this->diTanggal(Kunjungan::query(), $rentang)
      ->when($saring['jenis'] ?? null, fn (Builder $q, $jenis) => $q->where('jenis', $jenis))
      ->when($saring['status'] ?? null, fn (Builder $q, $status) => $q->where('status', $status))
      ->when(trim($saring['cari'] ?? ''), fn (Builder $q, $cari) => $q->where(fn (Builder $q) => $q
        ->where('ip', 'like', addcslashes($cari, '%_\\') . '%')
        ->orWhereLike('alamat', '%' . addcslashes($cari, '%_\\') . '%')
        ->orWhereLike('asal', '%' . addcslashes($cari, '%_\\') . '%')
        ->orWhereLike('pengguna', '%' . addcslashes($cari, '%_\\') . '%')))
      ->when($saring['keadaan'] ?? null, fn (Builder $q, $keadaan) => $this->berkeadaan($q, $keadaan))
      ->orderByDesc('id');
  }

  /** Urutannya sama dengan label di barisnya: sedang diblokir, Anda, perayap asli, lalu pernah atau belum diblokir. */
  private function berkeadaan(Builder $q, string $keadaan): Builder
  {
    $riwayat = fn () => Blokir::where('usulan', false);
    $diblokir = Blokir::aktif()->whereIn('id', $riwayat()->groupBy('jaring')->selectRaw('max(id)'))->select('jaring');
    if ($keadaan === 'diblokir') {
      return $q->whereIn('jaring', $diblokir);
    }

    $q->whereNotIn('jaring', $diblokir);
    if ($keadaan === 'anda') {
      return $q->where('jaring', $this->jaringAnda());
    }

    $q->where('jaring', '!=', $this->jaringAnda());
    $perayap = array_keys($this->perayap($q->clone()->select('jaring')));
    if ($keadaan === 'perayap') {
      return $q->whereIn('jaring', $perayap);
    }

    return $q->whereNotIn('jaring', $perayap)->whereIn('jaring', $riwayat()->select('jaring'), not: $keadaan === 'belum');
  }

  /** @param array{CarbonImmutable, CarbonImmutable}|null $rentang */
  private function diTanggal(Builder $q, ?array $rentang): Builder
  {
    return $rentang ? $q->whereBetween('waktu', [
      $rentang[0]->setTimezone(config('app.timezone')), $rentang[1]->endOfDay()->setTimezone(config('app.timezone')),
    ]) : $q;
  }

  /**
   * Kejadian per jam selama 24 jam terakhir, untuk grafik kecil di sidebar.
   *
   * @return array<int, array{jam: string, semua: int, buruk: int}>
   */
  private function aktivitas(): array
  {
    $awal = now()->startOfHour()->subHours(23);
    $jam = 'substr(cast(waktu as char(19)), 1, 13)';
    $isi = Kunjungan::where('waktu', '>=', $awal)->groupByRaw($jam)
      ->selectRaw("$jam as jam, count(*) as semua, sum(case when jenis in ('" . implode("', '", Kunjungan::MENCURIGAKAN) . "') then 1 else 0 end) as buruk")
      ->get()->keyBy('jam');

    return array_map(function (int $i) use ($awal, $isi) {
      $ini = $awal->copy()->addHours($i);
      $data = $isi[$ini->format('Y-m-d H')] ?? null;

      $ini->setTimezone(config('threatwatch.zona_waktu'));

      return ['jam' => $ini->format('H.i') . '–' . $ini->copy()->addHour()->format('H.i T'), 'semua' => (int) $data?->semua, 'buruk' => (int) $data?->buruk];
    }, range(0, 23));
  }

  /** Halaman dasbor lengkap dengan isi sidebar-nya; juga dipakai PemeriksaanController. */
  public function tampil(string $halaman, array $data)
  {
    $respons = response()->view("threatwatch::$halaman", $this->isian($halaman, $data))->header('Cache-Control', 'no-store, private');
    rescue(Pembaru::matikanDarurat(...), report: false);

    return $respons;
  }

  /** Data yang dipakai kerangka halaman dan pembaruan otomatisnya. */
  private function isian(string $halaman, array $data): array
  {
    return $data + [
      'halaman' => $halaman,
      'langsung' => (bool) $this->aturan->ambil('langsung'),
      'mode' => $this->aturan->ambil('mode'),
      'jaringAnda' => $this->jaringAnda(),
      'aktivitas' => $this->aktivitas(),
      'pengguna' => $this->pengguna(),
      'jumlahAktif' => isset($data['aktif']) ? $data['aktif']->count() : Blokir::aktif()->count(),
      'jumlahUsulan' => isset($data['usulan']) ? $data['usulan']->count() : $this->usulan()->count(),
      'jumlahTemuan' => Pemeriksa::jumlah(),
      'lama' => self::LAMA,
      'pilihanAlasan' => [...array_values(Detektor::LABEL), 'Tebak password login', 'Coba login nama terlarang', 'Gagal login dari luar negeri', 'Googlebot palsu',
        'Banyak 404, pemindai otomatis', 'Permintaan beruntun berlebihan', 'Menyerang lagi setelah diblokir'],
    ];
  }

  /** Blokir terakhir tiap jaringan di daftar ini, mana yang masih berlaku, dan mana perayap resmi. Kuncinya jaringannya. */
  private function riwayatBlokir(Collection $baris): array
  {
    $riwayat = Blokir::where('usulan', false)->whereIn('jaring', $baris->pluck('jaring')->unique())->orderBy('id')->get()->keyBy('jaring');

    return ['riwayat' => $riwayat, 'terblokir' => $riwayat->filter->berlaku(), 'perayap' => $this->perayap($baris->pluck('jaring')->unique())];
  }

  /** @return array<string, string> jaringan => mesin pencarinya. Hanya yang mengaku perayap yang diperiksa lewat DNS. */
  private function perayap(Collection|Builder $jaring): array
  {
    $mengaku = $this->mengakuPerayap($jaring)->distinct()->pluck('jaring', 'ip');

    return collect($this->bot->kenali($mengaku->keys()->all()))->mapWithKeys(fn ($mesin, $ip) => [$mengaku[$ip] => $mesin])->all();
  }

  private function mengakuPerayap(Collection|Builder $jaring): Builder
  {
    return Kunjungan::whereIn('jaring', $jaring)
      ->where(fn (Builder $q) => array_map(fn ($kata) => $q->orWhereLike('agen', "%$kata%"), BotResmi::MENGAKU));
  }

  private function jaringAnda(): string
  {
    return AlamatIp::jaring(AlamatIp::dari(request()));
  }

  /** Usulan blokir dari mode pantau, seminggu terakhir. */
  private function usulan(): Collection
  {
    return Blokir::where('usulan', true)->whereNull('dilepas_pada')->where('dibuat_pada', '>=', now()->subDays(7))->orderByDesc('id')->limit(50)->get();
  }

  private function baris(string $teks): Collection
  {
    return collect(preg_split('/[\s,;]+/', $teks))->map(trim(...))->filter()->unique()->values();
  }

  private function pengguna(): string
  {
    return Akun::aktif()->username;
  }
}
