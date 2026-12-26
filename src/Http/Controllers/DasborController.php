<?php

namespace Threatwatch\Http\Controllers;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Validation\Rule;
use Symfony\Component\HttpFoundation\IpUtils;
use Threatwatch\AlamatIp;
use Threatwatch\DaftarBlokir;
use Threatwatch\Detektor;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;
use Threatwatch\Pengaturan;
use Threatwatch\Threatwatch;

final class DasborController
{
  /** Lama blokir di dasbor: detik => tulisan. 0 = permanen. */
  public const LAMA = [
    3600 => '1 jam', 21600 => '6 jam', 86400 => '1 hari', 172800 => '2 hari', 432000 => '5 hari',
    864000 => '10 hari', 2592000 => '30 hari', 0 => 'Permanen',
  ];

  private const PER_HALAMAN = 50;

  public function __construct(private DaftarBlokir $daftar, private Pengaturan $aturan) {}

  public function ringkasan(Request $request)
  {
    $zona = config('threatwatch.zona_waktu');
    $hari = collect(range(6, 0))->map(function (int $lalu) use ($zona) {
      $awal = now($zona)->startOfDay()->subDays($lalu);
      $jumlah = Kunjungan::whereBetween('waktu', [$awal->copy()->setTimezone(config('app.timezone')), $awal->copy()->endOfDay()->setTimezone(config('app.timezone'))])
        ->whereIn('jenis', ['serangan', 'login_gagal'])->selectRaw('jenis, count(*) as n')->groupBy('jenis')->pluck('n', 'jenis');

      return ['tanggal' => $awal, 'serangan' => (int) ($jumlah['serangan'] ?? 0), 'login_gagal' => (int) ($jumlah['login_gagal'] ?? 0)];
    });
    $this->daftar->selaraskan();

    return $this->tampil('ringkasan', [
      'hari' => $hari,
      'jumlahBlokir' => Blokir::aktif()->count(),
      'kunjungan' => Kunjungan::where('waktu', '>=', now()->subDay())->count(),
      'usulan' => $this->usulan(),
      'teratas' => Kunjungan::whereIn('jenis', ['serangan', 'login_gagal', 'diblokir'])->where('waktu', '>=', now()->subDays(7))
        ->selectRaw('jaring, max(ip) as ip, max(negara) as negara, max(waktu) as waktu, count(*) as n')
        ->groupBy('jaring')->orderByDesc('n')->limit(8)->get(),
      'terblokir' => Blokir::aktif()->pluck('jaring')->flip(),
      'ipAnda' => AlamatIp::dari($request),
      'htaccess' => $this->htaccessTerpasang(),
      'bisaDitulis' => is_writable(is_dir(Threatwatch::folder('blokir')) ? Threatwatch::folder('blokir') : storage_path('framework')),
    ]);
  }

  public function laluLintas(Request $request)
  {
    $saring = $request->validate([
      'jenis' => ['nullable', Rule::in(array_keys(Kunjungan::JENIS))],
      'cari' => 'nullable|string|max:100',
      'sebelum' => 'nullable|integer',
      'sejak' => 'nullable|integer',
    ]);

    $kunjungan = Kunjungan::query()
      ->when($saring['jenis'] ?? null, fn (Builder $q, $jenis) => $q->where('jenis', $jenis))
      ->when(trim($saring['cari'] ?? ''), fn (Builder $q, $cari) => $q->where(fn (Builder $q) => $q
        ->where('ip', 'like', addcslashes($cari, '%_\\') . '%')
        ->orWhereLike('alamat', '%' . addcslashes($cari, '%_\\') . '%')
        ->orWhereLike('pengguna', '%' . addcslashes($cari, '%_\\') . '%')))
      ->when($saring['sebelum'] ?? null, fn (Builder $q, $id) => $q->where('id', '<', $id))
      ->when(isset($saring['sejak']), fn (Builder $q) => $q->where('id', '>', $saring['sejak']))
      ->orderByDesc('id')->limit(self::PER_HALAMAN)->get();

    $terblokir = Blokir::aktif()->pluck('jaring')->flip();

    if (isset($saring['sejak'])) {
      return response()->json([
        'terakhir' => $kunjungan->first()?->id ?? (int) $saring['sejak'],
        'html' => view('threatwatch::baris-kunjungan', compact('kunjungan', 'terblokir') + ['jaringAnda' => $this->jaringAnda()])->render(),
      ]);
    }

    return $this->tampil('lalu-lintas', compact('kunjungan', 'terblokir') + [
      'jenis' => $saring['jenis'] ?? null,
      'cari' => $saring['cari'] ?? '',
      'awal' => ! isset($saring['sebelum']),
      'masihAda' => $kunjungan->count() === self::PER_HALAMAN,
    ]);
  }

  public function blokir()
  {
    $this->daftar->selaraskan();

    return $this->tampil('blokir', [
      'aktif' => Blokir::aktif()->orderByDesc('id')->get(),
      'usulan' => $this->usulan(),
      'riwayat' => Blokir::where('usulan', false)->where(fn (Builder $q) => $q->whereNotNull('dilepas_pada')->orWhere('sampai', '<=', now()))
        ->orderByDesc('id')->limit(30)->get(),
    ]);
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
    $tolak = $this->daftar->blokir($b->ip, null, $b->alasan, 'manual', $this->pengguna());

    return $tolak ? back()->withErrors(['ip' => $tolak]) : back()->with('threatwatch', "{$b->nama()} diblokir permanen.");
  }

  /** Melepas blokir, atau mengabaikan usulan. */
  public function lepas(int $id): RedirectResponse
  {
    $b = Blokir::whereNull('dilepas_pada')->findOrFail($id);
    $this->daftar->lepas($b->ip, $this->pengguna());

    return back()->with('threatwatch', $b->usulan ? "Usulan untuk {$b->nama()} diabaikan." : "Blokir {$b->nama()} dilepas.");
  }

  public function pengaturan()
  {
    return $this->tampil('pengaturan', ['a' => $this->aturan->semua()]);
  }

  public function simpanPengaturan(Request $request): RedirectResponse
  {
    $lama = Rule::in(array_filter(array_keys(self::LAMA)));
    $data = $request->validate([
      'mode' => 'required|in:pantau,lindungi',
      'serangan' => 'required|integer|between:1,100',
      'lama_blokir' => ['required', $lama],
      'banyak_404' => 'required|integer|between:10,1000',
      'permintaan_per_menit' => 'required|integer|between:60,10000',
      'gagal_login' => 'required|integer|between:3,100',
      'lama_blokir_login' => ['required', $lama],
      'nama_terlarang' => 'nullable|string|max:2000',
      'daftar_putih' => ['nullable', 'string', 'max:5000', function ($isian, $nilai, $gagal) {
        foreach ($this->baris($nilai) as $ip) {
          [$alamat, $awalan] = array_pad(explode('/', $ip, 2), 2, null);
          $maks = str_contains($alamat, ':') ? 128 : 32;
          if (! filter_var($alamat, FILTER_VALIDATE_IP) || ($awalan !== null && (! ctype_digit($awalan) || $awalan > $maks || $awalan < 8))) {
            $gagal("\"$ip\" bukan alamat IP atau rentang yang benar.");
          }
        }
      }],
    ]);

    foreach (['nama_terlarang', 'daftar_putih'] as $daftar) {
      $data[$daftar] = $this->baris($data[$daftar] ?? '')->all();
    }
    foreach (['serangan', 'lama_blokir', 'banyak_404', 'permintaan_per_menit', 'gagal_login', 'lama_blokir_login'] as $angka) {
      $data[$angka] = (int) $data[$angka];
    }
    $this->aturan->simpan($data);

    // IP yang baru masuk daftar putih langsung dibebaskan.
    foreach ($data['daftar_putih'] === [] ? [] : Blokir::aktif()->pluck('ip') as $ip) {
      IpUtils::checkIp($ip, $data['daftar_putih']) && $this->daftar->lepas($ip, $this->pengguna());
    }

    return back()->with('threatwatch', 'Pengaturan disimpan dan langsung berlaku.');
  }

  /** Pemilik jaringan sebuah IP dari RDAP (pengganti Whois), disimpan sehari. */
  public function pemilikIp(Request $request): JsonResponse
  {
    $ip = AlamatIp::baku($request->validate(['ip' => 'required|ip'])['ip']);
    if (AlamatIp::lokal($ip)) {
      return response()->json(['pemilik' => 'IP lokal']);
    }

    $pemilik = Cache::get("threatwatch:pemilik:$ip");
    if ($pemilik === null) {
      $data = rescue(fn () => Http::timeout(8)->acceptJson()->get("https://rdap.org/ip/$ip")->throw()->json(), report: false);
      if (! $data) {
        return response()->json(['pemilik' => 'Tidak bisa diperiksa sekarang'], 502);
      }
      $nama = collect($data['entities'] ?? [])
        ->sortByDesc(fn ($e) => in_array('registrant', $e['roles'] ?? [], true))
        ->map(fn ($e) => collect($e['vcardArray'][1] ?? [])->firstWhere(0, 'fn')[3] ?? null)->filter()->first();
      $pemilik = implode(' · ', array_unique(array_filter([$nama, $data['name'] ?? null, $data['country'] ?? null]))) ?: 'Tidak diketahui';
      Cache::put("threatwatch:pemilik:$ip", $pemilik, 86400);
    }

    return response()->json(['pemilik' => $pemilik]);
  }

  private function tampil(string $halaman, array $data)
  {
    return response()->view("threatwatch::$halaman", $data + [
      'halaman' => $halaman,
      'mode' => $this->aturan->ambil('mode'),
      'jaringAnda' => $this->jaringAnda(),
      'lama' => self::LAMA,
      'pilihanAlasan' => [...array_values(Detektor::LABEL), 'Tebak password login', 'Coba login nama terlarang', 'Googlebot palsu',
        'Banyak 404, pemindai otomatis', 'Permintaan beruntun berlebihan', 'Menyerang lagi setelah diblokir'],
    ])->header('Cache-Control', 'no-store, private');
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

  /** Blok .htaccess hanya berguna di Apache dan LiteSpeed; di server lain tidak perlu diingatkan. */
  private function htaccessTerpasang(): bool
  {
    if (! preg_match('/apache|litespeed/i', (string) request()->server('SERVER_SOFTWARE'))) {
      return true;
    }

    foreach ([public_path('.htaccess'), base_path('.htaccess')] as $berkas) {
      if (is_file($berkas) && str_contains((string) @file_get_contents($berkas), 'BEGIN Threatwatch')) {
        return true;
      }
    }

    return false;
  }

  private function pengguna(): ?string
  {
    foreach ((array) config('threatwatch.guard') as $guard) {
      if ($u = Auth::guard($guard)->user()) {
        return mb_substr((string) ($u->name ?? $u->email ?? $u->getAuthIdentifier()), 0, 150);
      }
    }

    return null;
  }
}
