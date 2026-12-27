{{-- Jawaban untuk angka langsung (dasbor.js): hanya potongan [data-angka] yang ada di halaman yang bertanya. --}}
@include('threatwatch::nadi')
@include('threatwatch::jumlah-menu', ['rute' => 'blokir'])
@include('threatwatch::jumlah-menu', ['rute' => 'pemeriksaan'])
@includeWhen($halaman === 'ringkasan', 'threatwatch::isi-ringkasan')
@includeWhen($halaman === 'blokir', 'threatwatch::angka-blokir')
