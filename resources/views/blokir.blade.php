@extends('threatwatch::rangka')
@section('judul', 'Blokir')
@php
  use Threatwatch\Tampilan;
  $sumber = fn ($b) => ['otomatis' => 'Otomatis', 'login' => 'Otomatis, login', 'manual' => 'Oleh ' . ($b->oleh ?? 'admin')][$b->sumber] ?? $b->sumber;
@endphp

@section('isi')
  <div class="kepala">
    <h1>Blokir</h1>
    <button class="utama" data-blokir="">Blokir IP</button>
  </div>

  @if ($usulan->isNotEmpty())
    <section class="kartu">
      <h2>Usulan</h2>
      <div>
        <p class="redup kecil" style="margin-bottom:12px">Mode pantau tidak memblokir sendiri. IP ini akan diblokir bila modenya "lindungi".</p>
        <table class="tumpuk">
          <thead><tr><th>IP</th><th>Alasan</th><th>Waktu</th><th></th></tr></thead>
          <tbody>
            @foreach ($usulan as $b)
              <tr>
                <td class="penuh"><a class="ip" href="{{ route('threatwatch.lalu-lintas', ['cari' => $b->ip]) }}">{{ $b->nama() }}</a></td>
                <td class="penuh">{{ $b->alasan }}</td>
                <td class="redup kecil rapat">{{ Tampilan::waktu($b->dibuat_pada) }}</td>
                <td class="dorong"><div class="aksi">
                  <form method="post" action="{{ route('threatwatch.blokir.lepas', $b->id) }}">@csrf<button class="kecil-tombol">Abaikan</button></form>
                  <button class="kecil-tombol" data-blokir="{{ $b->ip }}" data-alasan="{{ $b->alasan }}">Blokir</button>
                </div></td>
              </tr>
            @endforeach
          </tbody>
        </table>
      </div>
    </section>
  @endif

  <section class="kartu">
    <h2>Sedang diblokir</h2>
    @if ($aktif->isEmpty())
      <p class="kosong">Tidak ada IP yang diblokir.</p>
    @else
      <table class="tumpuk">
        <thead><tr><th>IP</th><th>Alasan</th><th>Sisa waktu</th><th></th></tr></thead>
        <tbody>
          @foreach ($aktif as $b)
            <tr>
              <td class="penuh"><a class="ip" href="{{ route('threatwatch.lalu-lintas', ['cari' => $b->ip]) }}">{{ $b->nama() }}</a></td>
              <td class="penuh patah">{{ $b->alasan }}<div class="redup kecil">{{ $sumber($b) }}, {{ Tampilan::waktu($b->dibuat_pada) }}</div></td>
              <td>{{ Tampilan::sisa($b->sampai) }}</td>
              <td class="dorong"><div class="aksi">
                @if ($b->sampai)<form method="post" action="{{ route('threatwatch.blokir.permanen', $b->id) }}">@csrf<button class="kecil-tombol">Jadikan permanen</button></form>@endif
                <form method="post" action="{{ route('threatwatch.blokir.lepas', $b->id) }}">@csrf<button class="kecil-tombol">Lepas</button></form>
              </div></td>
            </tr>
          @endforeach
        </tbody>
      </table>
    @endif
  </section>

  @if ($riwayat->isNotEmpty())
    <section class="kartu">
      <h2>Sudah selesai</h2>
      <table class="tumpuk">
        <thead><tr><th>IP</th><th>Alasan</th><th>Diblokir</th><th>Selesai</th></tr></thead>
        <tbody>
          @foreach ($riwayat as $b)
            <tr>
              <td class="penuh"><span class="ip">{{ $b->nama() }}</span></td>
              <td class="penuh patah">{{ $b->alasan }}</td>
              <td class="redup kecil rapat">{{ Tampilan::waktu($b->dibuat_pada) }}</td>
              <td class="redup kecil">{{ $b->dilepas_pada ? 'Dilepas' . ($b->dilepas_oleh ? " ({$b->dilepas_oleh})" : '') . ', ' . Tampilan::waktu($b->dilepas_pada) : 'Habis waktunya, ' . Tampilan::waktu($b->sampai) }}</td>
            </tr>
          @endforeach
        </tbody>
      </table>
    </section>
  @endif
@endsection
