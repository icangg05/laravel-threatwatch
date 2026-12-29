// Isian yang tidak bisa digayakan peramban: pilihan (select) dan tanggal. Isinya muncul sebagai popover di lapisan teratas,
// jadi tidak terpotong panel yang bergulir maupun dialog.
(() => {
  const BANYAK = 10 // lebih dari ini wajib ada kotak cari
  const buat = (nama, atribut = {}, ...isi) => {
    const e = document.createElement(nama)
    for (const [k, v] of Object.entries(atribut)) k in e && k !== 'role' ? (e[k] = v) : e.setAttribute(k, v)
    e.append(...isi)
    return e
  }
  const ikon = (d) => {
    const s = document.createElement('template')
    s.innerHTML = `<svg class="ikon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${d}"/></svg>`
    return s.content.firstChild
  }

  // Letakkan popover di bawah tombolnya, atau di atas bila tempatnya kurang.
  const letakkan = (kotak, tombol, lebar) => {
    const t = tombol.getBoundingClientRect()
    kotak.style.width = lebar ? `${Math.max(t.width, lebar)}px` : ''
    const [w, h] = [kotak.offsetWidth, kotak.offsetHeight]
    const bawah = innerHeight - t.bottom - 8
    kotak.style.left = `${Math.max(8, Math.min(t.left, innerWidth - w - 8))}px`
    kotak.style.top = `${bawah < h && t.top > bawah ? Math.max(8, t.top - h - 4) : t.bottom + 4}px`
  }
  const tempel = (kotak, tombol, lebar, saatBuka) => {
    tombol.popoverTargetElement = kotak
    const tutup = (e) => { if (!kotak.contains(e.target)) kotak.hidePopover() }
    kotak.addEventListener('toggle', (e) => {
      const buka = e.newState === 'open'
      tombol.setAttribute('aria-expanded', buka)
      if (buka) {
        letakkan(kotak, tombol, lebar)
        saatBuka()
      }
      document[buka ? 'addEventListener' : 'removeEventListener']('scroll', tutup, true)
    })
  }

  let nomor = 0
  const pasangPilihan = () => document.querySelectorAll('select:not(.asli)').forEach((asli) => {
    const id = `tw-pilih-${++nomor}`
    const label = document.querySelector(`label[for="${asli.id}"]`)
    label.id ||= `${id}-label`
    const tulisan = buat('span', { className: 'satu' })
    const tombol = buat('button', { type: 'button', className: 'pilih-tombol', role: 'combobox', 'aria-haspopup': 'listbox', 'aria-expanded': 'false', 'aria-controls': id, 'aria-labelledby': label.id }, tulisan, ikon('m8 9.5 4-4 4 4M8 14.5l4 4 4-4'))
    const daftar = buat('ul', { id, role: 'listbox', tabIndex: -1, 'aria-labelledby': label.id })
    const cari = asli.options.length > BANYAK ? buat('input', { type: 'text', placeholder: 'Cari…', autocomplete: 'off', 'aria-label': 'Cari pilihan', 'aria-controls': id }) : null
    const kosong = buat('p', { className: 'pilih-kosong', hidden: true, textContent: 'Tidak ditemukan' })
    const kotak = buat('div', { className: 'melayang pilih-isi', popover: 'auto' }, ...(cari ? [buat('div', { className: 'pilih-cari' }, ikon('M17 11a6 6 0 1 1-12 0 6 6 0 0 1 12 0zM15.5 15.5 20 20'), cari)] : []), daftar, kosong)
    let aktif = null

    const sorot = (baris) => {
      aktif?.classList.remove('sorot')
      aktif = baris
      aktif?.classList.add('sorot')
      aktif?.scrollIntoView({ block: 'nearest' })
      ;(cari || daftar).setAttribute('aria-activedescendant', aktif?.id || '')
    }
    const segarkan = () => {
      tulisan.textContent = (asli.value === '' && asli.dataset.judul) || (asli.selectedOptions[0]?.textContent ?? '')
      for (const baris of daftar.children) baris.setAttribute('aria-selected', baris.dataset.nomor === String(asli.selectedIndex))
    }
    const pilih = (baris) => {
      if (!baris) return
      asli.selectedIndex = Number(baris.dataset.nomor)
      kotak.hidePopover()
      tombol.focus()
      asli.dispatchEvent(new Event('change', { bubbles: true }))
    }
    const tampil = () => [...daftar.children].filter((b) => !b.hidden)

    ;[...asli.options].forEach((o, i) => daftar.append(buat('li', { id: `${id}-${i}`, role: 'option', 'data-nomor': i }, buat('span', { textContent: o.textContent }), ...(o.dataset.ket ? [buat('small', { textContent: o.dataset.ket })] : []), ikon('m5 12.5 4.5 4.5L19 7.5'))))
    daftar.addEventListener('click', (e) => pilih(e.target.closest('li')))
    daftar.addEventListener('pointermove', (e) => { const b = e.target.closest('li'); if (b && b !== aktif) sorot(b) })
    cari?.addEventListener('input', () => {
      const kata = cari.value.trim().toLowerCase()
      for (const b of daftar.children) b.hidden = !b.textContent.toLowerCase().includes(kata)
      kosong.hidden = tampil().length > 0
      sorot(tampil()[0] ?? null)
    })
    kotak.addEventListener('keydown', (e) => {
      const ada = tampil()
      const i = ada.indexOf(aktif)
      const tuju = { ArrowDown: ada[Math.min(i + 1, ada.length - 1)], ArrowUp: ada[Math.max(i - 1, 0)], ...(cari ? {} : { Home: ada[0], End: ada.at(-1) }) }[e.key]
      if (tuju) sorot(tuju)
      else if (e.key === 'Enter' || (e.key === ' ' && !cari)) pilih(aktif)
      else if (e.key === 'Tab') return kotak.hidePopover()
      else if (!cari && e.key.length === 1) return sorot(ada.find((b) => b.textContent.toLowerCase().startsWith(e.key.toLowerCase())) ?? aktif)
      else return
      e.preventDefault()
    })
    tombol.addEventListener('keydown', (e) => {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
      e.preventDefault()
      kotak.showPopover()
    })
    tempel(kotak, tombol, 'saring' in asli.dataset ? 264 : 180, () => {
      if (cari) {
        cari.value = ''
        cari.dispatchEvent(new Event('input'))
      }
      sorot(daftar.children[asli.selectedIndex] ?? daftar.firstChild)
      ;(cari || daftar).focus({ preventScroll: true })
    })

    // Select aslinya tetap mengirim nilai dan diperiksa peramban; label dan pesan galatnya diteruskan ke tombol.
    asli.classList.add('asli')
    asli.tabIndex = -1
    asli.setAttribute('aria-hidden', 'true')
    asli.addEventListener('focus', () => tombol.focus())
    asli.addEventListener('change', segarkan)
    const bungkus = buat('div', { className: 'pilih' })
    asli.before(bungkus)
    bungkus.append(asli, tombol, kotak)
    segarkan()
  })
  pasangPilihan()
  window.threatwatchPilihan = pasangPilihan // untuk isi yang diganti tanpa memuat ulang (dasbor.js)

  // Negara yang dikecualikan di Pengaturan: yang dipilih menjadi keping, dan baru berlaku setelah disimpan.
  const negara = document.querySelector('[data-negara]')
  if (negara) {
    const pilihan = document.querySelector('[data-tambah-negara]')
    const tombolPilih = pilihan.parentNode.querySelector('.pilih-tombol')
    pilihan.addEventListener('change', () => {
      const [kode, nama] = [pilihan.value, pilihan.selectedOptions[0].textContent]
      if (!kode) return
      pilihan.value = ''
      pilihan.dispatchEvent(new Event('change'))
      const ada = negara.querySelector(`input[value="${kode}"]`)?.parentNode
      if (ada) return ada.animate([{ background: 'var(--cincin)' }, {}], 600)
      const hapus = buat('button', { type: 'button', className: 'polos', 'data-hapus-negara': '', 'aria-label': `Hapus ${nama}`, title: 'Hapus' }, ikon('M6 6l12 12M18 6 6 18'))
      const bendera = buat('img', { className: 'bendera', src: negara.dataset.bendera.replace(/XX$/, kode), alt: '', width: 20, height: 14 })
      negara.append(buat('li', {}, buat('input', { type: 'hidden', name: 'negara_kecuali[]', value: kode }), bendera, buat('span', { textContent: nama }), hapus))
    })
    negara.addEventListener('click', (e) => {
      const tombol = e.target.closest('[data-hapus-negara]')
      if (!tombol) return
      const baris = tombol.parentNode
      const tuju = (baris.nextElementSibling ?? baris.previousElementSibling)?.querySelector('button') ?? tombolPilih
      baris.remove()
      tuju.focus()
    })
  }

  // Menu kecil di sebuah tombol [data-menu="id"], isinya tautan dan boleh satu formulir.
  document.querySelectorAll('[data-menu]').forEach((tombol) => {
    const kotak = document.getElementById(tombol.dataset.menu)
    tempel(kotak, tombol, 216, () => kotak.querySelector('a').focus({ preventScroll: true }))
    kotak.addEventListener('click', (e) => e.target.closest('a') && kotak.hidePopover())
    kotak.addEventListener('submit', () => kotak.hidePopover())
  })

  // Saringan Log Keamanan langsung berlaku begitu dipilih, dan yang lain tetap terpasang.
  const saring = (nama, nilai) => {
    const u = new URL(location.href)
    u.searchParams.delete('halaman')
    nilai ? u.searchParams.set(nama, nilai) : u.searchParams.delete(nama)
    location.assign(u)
  }
  document.querySelectorAll('[data-saring]').forEach((s) => s.addEventListener('change', () => saring(s.name, s.value)))

  // Tanggal di Log Keamanan: pilihan cepat dan kalender. Klik pertama memilih satu hari, klik kedua menjadikannya rentang.
  const tombol = document.querySelector('[data-tanggal]')
  if (!tombol) return
  const { hariIni, terlama } = tombol.dataset
  const teks = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
  const hari = (s) => new Date(`${s}T00:00`)
  const geser = (s, n) => { const d = hari(s); d.setDate(d.getDate() + n); return teks(d) }
  const tulis = (d, gaya) => new Intl.DateTimeFormat('id', gaya).format(d)
  let [dari, sampai] = [tombol.dataset.dari, tombol.dataset.sampai]
  let separuh = false
  let bulan = hari(sampai || hariIni)
  bulan.setDate(1)

  const cepat = [['Hari ini', '', hariIni, hariIni], ['Kemarin', geser(hariIni, -1), geser(hariIni, -1), geser(hariIni, -1)], ['7 hari terakhir', `${geser(hariIni, -6)}..${hariIni}`, geser(hariIni, -6), hariIni], ['Semua tanggal', 'semua', '', '']]
  const judul = buat('b', { 'aria-live': 'polite' })
  const kisi = buat('div', { className: 'kalender-kisi' })
  const pakai = buat('button', { type: 'button', className: 'utama', textContent: 'Terapkan' })
  const kabar = buat('span', { className: 'redup' })
  const pindah = (n, nama, d) => {
    const b = buat('button', { type: 'button', className: 'polos', 'aria-label': nama }, ikon(d))
    b.addEventListener('click', () => { bulan.setMonth(bulan.getMonth() + n); gambar() })
    return b
  }
  const [mundur, maju] = [pindah(-1, 'Bulan sebelumnya', 'm14 6-6 6 6 6'), pindah(1, 'Bulan berikutnya', 'm10 6 6 6-6 6')]
  const kotak = buat('div', { className: 'melayang kalender', popover: 'auto', role: 'dialog', 'aria-label': 'Pilih tanggal' },
    buat('div', { className: 'kalender-cepat' }, ...cepat.map(([nama, nilai, a, b]) => {
      const e = buat('button', { type: 'button', className: 'polos', textContent: nama, 'aria-pressed': String(a === dari && b === sampai) })
      e.addEventListener('click', () => saring('tanggal', nilai))
      return e
    })),
    buat('div', { className: 'kalender-bulan' }, buat('div', { className: 'kalender-judul' }, mundur, judul, maju), kisi, buat('div', { className: 'kalender-kaki' }, kabar, pakai)))

  const gambar = () => {
    judul.textContent = tulis(bulan, { month: 'long', year: 'numeric' })
    const akhir = new Date(bulan.getFullYear(), bulan.getMonth() + 1, 0)
    mundur.disabled = teks(bulan) <= terlama
    maju.disabled = teks(akhir) >= hariIni
    kisi.replaceChildren(...['Sen', 'Sel', 'Rab', 'Kam', 'Jum', 'Sab', 'Min'].map((h) => buat('span', { textContent: h, className: 'redup' })))
    for (let i = 1; i <= akhir.getDate(); i++) {
      const s = teks(new Date(bulan.getFullYear(), bulan.getMonth(), i))
      const b = buat('button', { type: 'button', textContent: i, disabled: s < terlama || s > hariIni, 'data-hari': s, 'aria-label': tulis(hari(s), { weekday: 'long', day: 'numeric', month: 'long' }), 'aria-pressed': String(s === dari || s === sampai) })
      if (s > dari && s < sampai) b.className = 'antara'
      if (s === hariIni) b.setAttribute('aria-current', 'date')
      if (i === 1) b.style.gridColumnStart = ((bulan.getDay() + 6) % 7) + 1
      kisi.append(b)
    }
    const pendek = (s) => tulis(hari(s), { day: 'numeric', month: 'short' })
    kabar.textContent = !dari ? 'Semua tanggal' : dari === sampai ? pendek(dari) : `${pendek(dari)} – ${pendek(sampai)}`
    pakai.disabled = !dari
  }
  kisi.addEventListener('click', (e) => {
    const s = e.target.closest('button')?.dataset.hari
    if (!s) return
    ;[dari, sampai] = separuh ? [dari, s].sort() : [s, s]
    separuh = !separuh
    gambar()
    kisi.querySelector(`[data-hari="${s}"]`).focus()
  })
  pakai.addEventListener('click', () => saring('tanggal', dari === sampai ? (dari === hariIni ? '' : dari) : `${dari}..${sampai}`))
  tombol.after(kotak)
  gambar()
  tempel(kotak, tombol, 0, () => (kisi.querySelector('[aria-pressed=true]') ?? kisi.querySelector('button:not(:disabled)'))?.focus({ preventScroll: true }))
})()
