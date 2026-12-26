{{-- Isi <head> bersama dasbor dan halaman masuk. --}}
@php
  $t = config('threatwatch.tampilan');
  // url(), bukan route(): bila cache rute di server masih yang lama, dasbor tetap terbuka dengan font sistem.
  $font = url(config('threatwatch.alamat') . '/font/roboto');
@endphp
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>{{ $judul }} · Threatwatch {{ $t['nama'] }}</title>
<link rel="icon" type="image/svg+xml" href="{{ \Threatwatch\Tampilan::logo() }}">
<link rel="preload" href="{{ $font }}" as="font" type="font/woff2" crossorigin>
<script>const THREATWATCH = @json(['tema' => $t['tema'] ?? 'ikut', 'kunci' => array_values((array) ($t['kunci_tema'] ?? []))]);{!! \Threatwatch\Tampilan::berkas('js/tema.js') !!}</script>
<style>
@font-face{font-family:"TW Roboto";font-weight:100 900;font-display:swap;src:url({{ $font }}) format("woff2")}
:root{--utama:{{ $t['warna'] }}}{!! \Threatwatch\Tampilan::berkas('css/dasbor.css') !!}</style>
