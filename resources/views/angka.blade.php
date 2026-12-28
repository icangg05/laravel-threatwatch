{{-- Jawaban untuk data yang diperbarui otomatis (dasbor.js): hanya potongan [data-angka] yang ada di halaman yang bertanya. --}}
<i data-tanda="{{ csrf_token() }}"></i>
@include('threatwatch::nadi')
@include('threatwatch::jumlah-menu', ['rute' => 'blokir'])
@include('threatwatch::jumlah-menu', ['rute' => 'pemeriksaan'])
@includeWhen($halaman === 'ringkasan', 'threatwatch::isi-ringkasan')
@includeWhen($halaman === 'blokir', 'threatwatch::angka-blokir')
