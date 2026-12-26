{{-- Isi <head> bersama dasbor dan halaman masuk. --}}
@php($t = config('threatwatch.tampilan'))
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>{{ $judul }} · Threatwatch {{ $t['nama'] }}</title>
<script>const THREATWATCH = @json(['tema' => $t['tema'] ?? 'ikut', 'kunci' => array_values((array) ($t['kunci_tema'] ?? []))]);{!! \Threatwatch\Tampilan::berkas('js/tema.js') !!}</script>
<style>:root{--utama:{{ $t['warna'] }}}{!! \Threatwatch\Tampilan::berkas('css/dasbor.css') !!}</style>
