@extends('threatwatch::rangka')
@section('judul', 'Ringkasan')

@section('aksi')
  <span class="redup kecil">IP Anda <span class="mono">{{ $ipAnda }}</span></span>
@endsection

@section('isi')
  @include('threatwatch::isi-ringkasan')
@endsection
