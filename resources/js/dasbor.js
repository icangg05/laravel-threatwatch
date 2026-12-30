(() => {
  // Potongan halaman yang bisa diganti tanpa memuat ulang, seperti yang terakhir dikirim server (sebelum diubah skrip di bawah):
  // [data-angka] setiap 5 detik ("Perbarui data otomatis"), [data-bagian] setelah sebuah tindakan, saat daftarnya berpindah halaman, atau
  // begitu isinya berubah.
  const dariServer = (atribut) => new Map([...document.querySelectorAll(`[${atribut}]`)].map((e) => [e, e.cloneNode(true)]))
  const angkaServer = dariServer('data-angka')
  const bagianServer = dariServer('data-bagian')
  let tunda = 0 // pembaruan otomatis menunggu sampai waktu ini

  // Ponsel: sidebar dibuka dari tombol menu, ditutup dengan tombolnya, tirai, atau Esc.
  const bukaMenu = document.querySelector('[data-buka-menu]')
  const aturMenu = (buka) => {
    document.body.classList.toggle('menu-buka', buka)
    bukaMenu.setAttribute('aria-expanded', buka)
    ;(buka ? document.querySelector('.sisi [data-tutup-menu]') : bukaMenu).focus()
  }
  bukaMenu.addEventListener('click', () => aturMenu(true))
  document.querySelectorAll('[data-tutup-menu]').forEach((e) => e.addEventListener('click', () => aturMenu(false)))
  addEventListener('keydown', (e) => e.key === 'Escape' && document.body.classList.contains('menu-buka') && aturMenu(false))

  // Ponsel: kartu "24 jam terakhir" bukan tautan, supaya batangnya bisa diketuk. Batangnya lebih sempit dari jari, jadi
  // ketukan di mana pun di kartu itu memilih batang yang terdekat; ketuk lagi untuk menutupnya.
  const nadi = document.querySelector('.nadi')
  const jam = [...nadi.querySelectorAll('.jam')]
  const lalulintas = nadi.getAttribute('href')
  const ponsel = matchMedia('(max-width:980px),(hover:none)')
  const pilihJam = (dipilih) => jam.forEach((j) => j.classList.toggle('pilih', j === dipilih))
  const aturNadi = () => {
    pilihJam()
    const [pasang, lepas] = ponsel.matches ? [['role', 'img'], 'href'] : [['href', lalulintas], 'role']
    nadi.setAttribute(...pasang)
    nadi.removeAttribute(lepas)
  }
  aturNadi()
  ponsel.addEventListener('change', aturNadi)
  nadi.addEventListener('click', (e) => {
    if (!ponsel.matches) return
    const { left, width } = nadi.querySelector('.nadi-grafik').getBoundingClientRect()
    const dekat = jam[Math.min(jam.length - 1, Math.max(0, Math.floor((e.clientX - left) / width * jam.length)))]
    pilihJam(dekat.classList.contains('pilih') ? null : dekat)
  })
  document.addEventListener('pointerdown', (e) => nadi.contains(e.target) || pilihJam())

  // Pemilik sebuah IP. Bila yang lain ditanyakan sebelum terjawab, jawaban lama dibuang (null).
  let tanya = 0
  const cariPemilik = async (alamat, ip) => {
    const ini = ++tanya
    let isi
    try {
      const r = await fetch(`${alamat}?ip=${encodeURIComponent(ip)}`, { headers: { Accept: 'application/json' } })
      const galat = { 404: 'Sesi berakhir, masuk lagi lewat link login Anda', 422: 'Alamat IP tidak benar' }[r.status]
      isi = galat ? { pemilik: galat } : await r.json()
    } catch {}
    return ini === tanya ? { pemilik: 'Tidak bisa diperiksa sekarang', ...isi } : null
  }

  // Formulir "Blokir IP": di dalam dialog, atau panel tetap di halaman Blokir. Tombol [data-blokir="IP"] mengisinya
  // (alasannya ditebak dari kejadiannya), lalu membuka dialognya atau, di halaman Blokir, langsung meminta konfirmasi.
  const f = document.querySelector('[data-formulir-blokir]')
  if (f) {
    const dialog = f.closest('dialog')
    const pilih = f.querySelector('select[name=alasan]')
    const tulis = f.querySelector('[data-alasan-lain]')
    const pemilik = f.querySelector('[data-pemilik]')

    const gantiAlasan = () => {
      const sendiri = pilih.value === ''
      tulis.hidden = tulis.disabled = !sendiri
      pilih.name = sendiri ? '' : 'alasan'
      pilih.required = !sendiri
    }
    pilih.addEventListener('change', (e) => {
      gantiAlasan()
      if (!tulis.hidden && e.bubbles) tulis.focus() // dipilih sendiri, bukan diisi tombol [data-blokir]
    })
    const kosongkan = () => {
      tanya++
      pemilik.textContent = ''
    }
    const periksa = async () => {
      if (!f.ip.value) return f.ip.focus()
      pemilik.textContent = 'Memeriksa…'
      const isi = await cariPemilik(f.dataset.pemilikIp, f.ip.value.trim())
      if (isi) pemilik.textContent = isi.pemilik
    }
    f.ip.addEventListener('input', kosongkan)

    document.addEventListener('click', (e) => {
      const buka = e.target.closest('[data-blokir]')
      if (buka) {
        const alasan = buka.dataset.alasan || ''
        const ada = alasan !== '' && [...pilih.options].some((o) => o.value === alasan)
        f.ip.value = buka.dataset.blokir
        tulis.value = ada ? '' : alasan
        pilih.value = ada ? alasan : '' // tidak ada yang cocok: tulis sendiri
        pilih.dispatchEvent(new Event('change'))
        kosongkan()
        if (!dialog) return f.requestSubmit()
        dialog.showModal()
        f.querySelector('.bahaya').focus()
        return
      }
      // Ikon di sebelah IP membuka dialog pemiliknya, juga tautan di panel Blokir. Di dalam dialog Blokir, jawabannya di sebelah isiannya.
      const cek = e.target.closest('[data-cek-ip]')
      if (cek) return bukaPemilik(cek.dataset.cekIp)
      if (!e.target.closest('[data-periksa]')) return
      if (dialog) return periksa()
      f.ip.value.trim() ? bukaPemilik(f.ip.value.trim()) : f.ip.focus()
    })

    const kotak = document.getElementById('dialog-pemilik')
    const bukaPemilik = async (ip) => {
      const isikan = (isi) => kotak.querySelectorAll('[data-isi]').forEach((d) => {
        d.textContent = isi[d.dataset.isi] ?? ''
        d.parentElement.hidden = !d.textContent
      })
      isikan({ ip, pemilik: 'Memeriksa…' })
      kotak.showModal()
      const isi = await cariPemilik(f.dataset.pemilikIp, ip)
      if (isi) isikan({ ip, ...(isi.rincian ? { pemilik: 'Tidak tercatat', ...isi.rincian } : isi) })
    }
  }

  // Formulir [data-yakin] baru dikirim setelah disetujui di dialog konfirmasi. Bila tombolnya beberapa, atributnya di tombol.
  const yakin = document.getElementById('dialog-yakin')
  if (yakin) {
    const ya = yakin.querySelector('[data-ya]')
    let kirim, tombol
    document.addEventListener('submit', (e) => {
      const atribut = { ...e.target.dataset, ...e.submitter?.dataset }
      if (!atribut.yakin) return
      e.preventDefault()
      kirim = e.target
      tombol = e.submitter
      const isi = Object.fromEntries(new FormData(kirim))
      isi.lama = kirim.lama?.selectedOptions[0].text
      isi.catatan = 'Seluruh situs tertutup bagi IP ini. Anda bisa melepasnya kapan saja.'
      yakin.querySelectorAll('[data-isi]').forEach((d) => {
        d.textContent = atribut[d.dataset.isi] ?? isi[d.dataset.isi] ?? ''
        if (d.matches('dd')) d.parentElement.hidden = !d.textContent // usulan belum punya lama blokir
      })
      yakin.querySelector('h2').textContent = atribut.yakin
      ya.textContent = atribut.tombol
      ya.className = atribut.warna ?? 'bahaya'
      ya.disabled = false
      yakin.showModal()
    })
    ya.addEventListener('click', () => {
      ya.disabled = true
      // submit() tidak menyertakan tombol yang ditekan, juga alamat tujuannya.
      if (tombol?.hasAttribute('formaction')) kirim.action = tombol.formAction
      if (tombol?.name) kirim.append(Object.assign(document.createElement('input'), { type: 'hidden', name: tombol.name, value: tombol.value }))
      kirim.submit()
    })
  }

  // Salin isi sebuah isian. Tanpa https, clipboard peramban tidak tersedia, jadi dipakai cara lama.
  const salin = async (isian) => {
    try {
      await navigator.clipboard.writeText(isian.value)
      return true
    } catch {
      isian.select()
      return document.execCommand('copy')
    }
  }
  document.addEventListener('click', async (e) => {
    const tombol = e.target.closest('[data-salin]')
    if (!tombol) return
    await salin(document.getElementById(tombol.dataset.salin))
    tombol.setAttribute('aria-pressed', true)
    tombol.title = 'Tersalin'
    setTimeout(() => {
      tombol.setAttribute('aria-pressed', false)
      tombol.title = 'Salin'
    }, 2000)
  })

  // Sandi acak: mengisi kedua isian sandi baru, menampilkannya, lalu menyalinnya. Tanpa huruf yang mudah tertukar (I l O o 0 1).
  document.querySelector('[data-buat-sandi]')?.addEventListener('click', async (e) => {
    const HURUF = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
    const sandi = Array.from(crypto.getRandomValues(new Uint32Array(20)), (n) => HURUF[n % HURUF.length]).join('')
    const { form } = e.currentTarget
    const isian = [form.sandi_baru, form.sandi_baru_confirmation]
    isian.forEach((i) => {
      i.value = sandi
      if (i.type === 'password') form.querySelector(`[data-lihat][aria-controls="${i.id}"]`).click()
    })
    const kabar = form.querySelector('[data-kabar-sandi]')
    kabar.textContent = await salin(isian[0])
      ? 'Sandi acak sudah disalin. Simpan dulu di tempat aman, lalu tekan Ganti sandi.'
      : 'Catat sandi di atas dulu, lalu tekan Ganti sandi.'
  })

  // Semua dialog: tombol pembuka [data-dialog], tombol tutup, atau klik di luarnya.
  document.addEventListener('click', (e) => {
    const buka = e.target.closest('[data-dialog]')
    if (buka) return document.getElementById(buka.dataset.dialog).showModal()
    const dialog = e.target.closest('dialog')
    if (dialog && (e.target === dialog || e.target.closest('[data-tutup]'))) dialog.close()
  })

  // Halaman Pemeriksaan: cari di daftar temuan, mis. nama folder, lalu Pilih semua hanya mengenai yang tampil.
  const cariTemuan = () => {
    const isian = document.querySelector('[data-cari-temuan]')
    if (!isian) return
    const kata = isian.value.trim().toLowerCase()
    let ada = 0
    document.querySelectorAll('.temuan>li').forEach((baris) => {
      const kotak = baris.querySelector('[data-pilih]')
      baris.hidden = !`${kotak.dataset.pilih} ${baris.querySelector('p').textContent}`.toLowerCase().includes(kata)
      ada += !baris.hidden
      if (baris.hidden) kotak.checked = false // yang tidak terlihat tidak ikut ditindak
    })
    document.querySelector('[data-temuan-kosong]').hidden = ada > 0
    document.querySelectorAll('[data-massal]').forEach(aturMassal)
  }
  document.addEventListener('input', (e) => e.target.matches('[data-cari-temuan]') && cariTemuan())

  // Halaman Blokir, Log Keamanan, dan Pemeriksaan: centang beberapa baris, lalu satu tindakan untuk semuanya dari bilah di bawah daftarnya.
  // Bila daftarnya beberapa halaman, setelah satu halaman tercentang ditawarkan [data-cocok]: semua yang cocok dengan saringannya.
  const angka = (n) => n.toLocaleString('id-ID')
  const terlihat = (bilah) => [...bilah.closest('.kartu').querySelectorAll(':is(tr,li):not([hidden]) [data-pilih]')]
  // Beberapa disebut namanya; bila banyak, jumlahnya per folder (bila barisnya punya data-induk).
  const sebut = (kena) => {
    if (kena.length <= 5 || !('induk' in kena[0].dataset)) return kena.slice(0, 5).map((k) => k.dataset.pilih).join(', ') + (kena.length > 5 ? `, dan ${angka(kena.length - 5)} lainnya` : '')
    const folder = new Map()
    kena.forEach((k) => folder.set(k.dataset.induk, (folder.get(k.dataset.induk) ?? 0) + 1))
    const urut = [...folder].sort((a, b) => b[1] - a[1])
    return urut.slice(0, 8).map(([nama, n]) => `${nama} (${angka(n)})`).join(', ') + (urut.length > 8 ? `, dan ${angka(urut.length - 8)} folder lain` : '')
  }
  // Di Log Keamanan satu IP bisa punya beberapa baris: dicentang bersama, dan dihitung sekali.
  const perIp = (bilah, daftar) => bilah.dataset.massal === 'ip' ? [...new Map(daftar.map((k) => [k.dataset.pilih, k])).values()] : daftar
  const aturMassal = (bilah) => {
    const semua = bilah.closest('.kartu').querySelector('[data-pilih-semua]')
    const cocok = bilah.querySelector('[data-cocok]')
    const gabungan = bilah.querySelector('[data-gabungan]')
    const kotak = terlihat(bilah)
    const dicentang = kotak.filter((k) => k.checked)
    const dipilih = perIp(bilah, dicentang)
    if (semua) {
      semua.checked = dicentang.length > 0 && dicentang.length === kotak.length
      semua.indeterminate = dicentang.length > 0 && !semua.checked
      semua.parentElement.hidden = !kotak.length
    }
    const semuaHalaman = Boolean(cocok && semua.checked && bilah.hasAttribute('data-semua-halaman'))
    bilah.toggleAttribute('data-semua-halaman', semuaHalaman)
    if (cocok) {
      cocok.hidden = semuaHalaman || !semua.checked
      bilah.elements.semua.disabled = !semuaHalaman
    }
    const jumlah = semuaHalaman ? Number(cocok.dataset.cocok) : dipilih.length
    bilah.hidden = !jumlah
    bilah.querySelector('[data-jumlah]').textContent = angka(jumlah)
    if (gabungan) gabungan.value = dipilih.map((k) => k.value).join()
    bilah.querySelectorAll('[data-tindakan]').forEach((t) => {
      const { kecuali, judul, pesan, sisa } = t.dataset
      const kena = dipilih.filter((k) => !kecuali || !(kecuali in k.dataset))
      const n = semuaHalaman ? jumlah - (kecuali ? Number(cocok.dataset[kecuali]) : 0) : kena.length
      t.disabled = !n
      t.dataset.yakin = judul.replace(':n', angka(n))
      if (pesan) t.dataset.catatan = pesan + (n < jumlah ? ` ${sisa.replace(':n', angka(jumlah - n))}` : '')
      t.dataset[bilah.dataset.massal] = !n ? '' : semuaHalaman ? cocok.dataset.sebutan : sebut(kena)
    })
  }
  const aturSemua = (bilah, centang) => terlihat(bilah).forEach((k) => { k.checked = centang })
  document.addEventListener('change', (e) => {
    const bilah = e.target.matches('[data-pilih],[data-pilih-semua]') && e.target.closest('.kartu').querySelector('[data-massal]')
    if (!bilah) return
    if (e.target.matches('[data-pilih-semua]')) aturSemua(bilah, e.target.checked)
    else if (bilah.dataset.massal === 'ip') terlihat(bilah).forEach((k) => { if (k.dataset.pilih === e.target.dataset.pilih) k.checked = e.target.checked })
    aturMassal(bilah)
  })
  document.addEventListener('click', (e) => {
    const tombol = e.target.closest('[data-cocok],[data-batal-pilih]')
    if (!tombol) return
    const bilah = tombol.closest('[data-massal]')
    if (tombol.matches('[data-cocok]')) bilah.setAttribute('data-semua-halaman', '')
    else aturSemua(bilah, false)
    aturMassal(bilah)
    ;(tombol.matches('[data-cocok]') ? bilah.querySelector('[data-batal-pilih]') : bilah.closest('.kartu').querySelector('[data-pilih-semua]')).focus()
  })
  document.querySelectorAll('[data-massal]').forEach(aturMassal)

  // Log Keamanan: satu baris per kejadian, isi lengkapnya dibuka dengan tombol panah.
  const rincian = (baris, buka) => {
    baris.classList.toggle('buka', buka)
    baris.querySelector('[data-rincian]').setAttribute('aria-expanded', buka)
  }
  const tombolSemua = () => [...document.querySelectorAll('[data-semua-rincian]')]
  const lingkup = (tombol) => tombol.closest('.kartu') ?? document // di halaman Blokir hanya baris di kartunya sendiri
  const tandai = (tombol, buka) => {
    tombol.setAttribute('aria-pressed', buka)
    tombol.querySelector('span').textContent = buka ? 'Tutup semua' : 'Buka semua'
  }
  document.addEventListener('click', (e) => {
    const baris = e.target.closest('[data-rincian]')?.closest('tr')
    if (!baris) return
    rincian(baris, !baris.classList.contains('buka'))
    // Semua barisnya sudah ditutup satu per satu: tidak ada lagi yang bisa ditutup.
    tombolSemua().forEach((t) => lingkup(t).querySelector('tr.buka') || tandai(t, false))
  })
  const aturRincian = (tombol, buka) => {
    tandai(tombol, buka)
    lingkup(tombol).querySelectorAll('[data-rincian]').forEach((b) => rincian(b.closest('tr'), buka))
  }
  document.addEventListener('click', (e) => {
    const tombol = e.target.closest('[data-semua-rincian]')
    if (tombol) aturRincian(tombol, tombol.getAttribute('aria-pressed') !== 'true')
  })

  // Arti status code: dari tombolnya, atau dari kode di sebuah baris (langsung ke kode itu).
  const status = document.getElementById('dialog-status')
  if (status) {
    const cari = status.querySelector('[data-cari-status]')
    const saring = () => {
      const kata = cari.value.trim().toLowerCase()
      let ada = 0
      status.querySelectorAll('section').forEach((s) => {
        let isi = 0
        s.querySelectorAll('[data-kode]').forEach((b) => {
          b.hidden = !b.textContent.toLowerCase().includes(kata)
          isi += !b.hidden
        })
        s.hidden = !isi
        ada += isi
      })
      status.querySelector('[data-status-kosong]').hidden = ada > 0
    }
    cari.addEventListener('input', saring)
    document.addEventListener('click', (e) => {
      const tombol = e.target.closest('[data-status]')
      if (!tombol) return
      cari.value = ''
      saring()
      status.querySelector('.dituju')?.classList.remove('dituju')
      status.showModal()
      const baris = tombol.dataset.status ? status.querySelector(`[data-kode="${tombol.dataset.status}"]`) : null
      baris?.classList.add('dituju')
      baris ? baris.scrollIntoView({ block: 'center' }) : (status.querySelector('.status-daftar').scrollTop = 0)
      status.querySelector(baris ? '.status-daftar' : 'input').focus({ preventScroll: true })
    })
  }

  // Nomor halaman: ketik lalu Enter untuk lompat; angka di luar rentang dijepit.
  document.addEventListener('focusin', (e) => e.target.matches('[data-lompat]') && e.target.select())
  document.addEventListener('keydown', (e) => e.key === 'Enter' && e.target.matches('[data-lompat]') && e.target.blur())
  document.addEventListener('change', (e) => {
    const isian = e.target.closest('[data-lompat]')
    if (!isian) return
    const ke = Math.min(Math.max(parseInt(isian.value, 10) || Number(isian.defaultValue), 1), Number(isian.max))
    isian.value = ke
    if (ke === Number(isian.defaultValue)) return
    const alamat = isian.dataset.lompat.replace('987654321', ke)
    isian.closest('[data-bagian=aktif]') ? bukaDaftar(alamat) : (location.href = alamat)
  })

  // Unduhan: tidak bisa lebih dari catatan yang ada, juga setelah daftarnya bertambah.
  const aturUnduhan = (jumlah) => {
    const menu = document.getElementById('tw-unduh')
    if (!menu) return
    menu.querySelectorAll('[data-banyak]').forEach((a) => { a.hidden = Number(a.dataset.banyak) > jumlah })
    menu.querySelector('[name=banyak]').max = jumlah
    menu.querySelector('[data-maks]').textContent = jumlah.toLocaleString('id')
  }

  // Isi [data-baris] dicocokkan menurut nomor barisnya: yang masih ada tetap di layar, jadi centang, rincian yang dibuka, dan posisi
  // gulirnya tidak hilang walaupun ada yang masuk di atasnya. sorot: baris yang baru masuk berkedip sebentar.
  const samakanBaris = (kini, lama, baru, sorot) => {
    const menurutNomor = (kotak) => new Map([...kotak.children].map((b) => [b.dataset.id, b]))
    const [ada, dulu, nanti] = [kini, lama, baru].map(menurutNomor)
    ada.forEach((baris, id) => nanti.has(id) || baris.remove())
    let letak = kini.firstElementChild
    nanti.forEach((isi, id) => {
      const baris = ada.get(id) ?? document.importNode(isi, true)
      if (ada.has(id)) samakan(baris, dulu.get(id), isi)
      else if (sorot) baris.classList.add('baru')
      if (baris === letak) letak = letak.nextElementSibling
      else kini.insertBefore(baris, letak)
    })
  }
  // Bandingkan kiriman server yang baru dengan yang lama, lalu ubah di layar hanya yang berbeda. Jadi balon grafik, tabel yang
  // dibuka, dan pilihan di layar tidak terganggu. Baris tanpa nomor (utuh) diganti seluruhnya, supaya centangnya tidak pindah ke baris lain.
  const samakan = (kini, lama, baru, { utuh, sorot } = {}) => {
    if (lama.isEqualNode(baru)) return
    if (lama.nodeName !== baru.nodeName || kini.nodeName !== lama.nodeName || (utuh && lama.matches?.('tr,li,details'))) return kini.replaceWith(document.importNode(baru, true))
    if (lama.matches?.('[data-baris]')) return samakanBaris(kini, lama, baru, sorot)
    if (lama.nodeType === Node.TEXT_NODE) {
      kini.data = baru.data
      return
    }
    for (const { name } of [...lama.attributes, ...baru.attributes]) {
      const nilai = baru.getAttribute(name)
      if (lama.getAttribute(name) === nilai) continue
      nilai === null ? kini.removeAttribute(name) : kini.setAttribute(name, nilai)
    }
    if (lama.childNodes.length !== baru.childNodes.length || kini.childNodes.length !== lama.childNodes.length) return kini.replaceChildren(...document.importNode(baru, true).childNodes)
    const isi = [...kini.childNodes]
    lama.childNodes.forEach((anak, i) => samakan(isi[i], anak, baru.childNodes[i], { utuh, sorot }))
  }
  const samakanSemua = (server, atribut, sumber, { lewati, sorot } = {}) => {
    for (const [kotak, lama] of server) {
      const baru = sumber.querySelector(`[${atribut}="${kotak.getAttribute(atribut)}"]`)
      if (!baru || lewati?.(kotak)) continue
      samakan(kotak, lama, baru, { utuh: atribut === 'data-bagian', sorot })
      server.set(kotak, baru)
    }
  }
  // Yang sedang dibaca tidak ikut bergeser saat ada baris masuk di atasnya, kecuali bila awal daftarnya memang sedang terlihat.
  // Peramban tidak melakukannya sendiri untuk baris tabel (overflow-anchor dimatikan di dasbor.css, supaya tidak dikerjakan dua kali).
  const tanpaBergeser = (kerja) => {
    const kepala = 100 // kira-kira tinggi judul halaman dan judul kolomnya, yang menutupi isinya
    const letak = [...document.querySelectorAll('[data-baris]>*')].map((b) => [b, b.getBoundingClientRect().top])
    kerja()
    const acuan = letak[0]?.[1] < kepala && letak.find(([b, atas]) => atas >= kepala && b.isConnected)
    if (!acuan) return
    const geser = () => acuan[0].getBoundingClientRect().top - acuan[1]
    document.getElementById('isi').scrollBy(0, geser()) // di layar lebar yang bergulir isinya, di ponsel seluruh halamannya
    scrollBy(0, geser())
  }
  // Session-nya mungkin baru dibuat lagi oleh "Ingat saya": formulir yang sudah terbuka ikut memakai token yang baru.
  const pakaiTanda = (tanda) => tanda && document.querySelectorAll('[name=_token]').forEach((i) => { i.value = tanda })

  // Ambil halaman ini lagi dari server (atau kirim formulirnya dulu), lalu ganti [data-bagian]-nya tanpa memuat ulang. Hasilnya
  // alamat akhirnya, atau null bila sudah didahului permintaan yang lebih baru.
  const daftarBlokir = document.querySelector('[data-daftar]')
  let daftarSemula = daftarBlokir?.dataset.daftar
  let diperbarui = Date.now()
  let urutan = 0
  let dimuat = 0 // yang belum terjawab
  const muat = async (alamat, kiriman, sorot) => {
    dimuat++
    try {
      return await muatIsi(alamat, kiriman, sorot)
    } finally {
      dimuat--
    }
  }
  const muatIsi = async (alamat, kiriman, sorot) => {
    const ini = ++urutan
    const r = await fetch(alamat, { ...kiriman, headers: { Accept: 'text/html' } })
    if (r.status === 404 || r.status === 419) throw new Error('Sesi berakhir. Masuk lagi lewat link login Anda.')
    if (!r.ok) throw new Error(`Server menjawab ${r.status}. Coba lagi sebentar lagi.`)
    const baru = new DOMParser().parseFromString(await r.text(), 'text/html')
    if (ini !== urutan) return null
    if (baru.body.dataset.versi !== document.body.dataset.versi) { // skrip di halaman ini milik versi yang lama
      removeEventListener('beforeunload', tahan)
      location.reload()
      return null
    }

    const ganti = () => {
      samakanSemua(angkaServer, 'data-angka', baru)
      samakanSemua(bagianServer, 'data-bagian', baru, { sorot })
    }
    sorot ? tanpaBergeser(ganti) : ganti()
    pakaiTanda(baru.querySelector('[name=_token]')?.value)
    baru.querySelectorAll('[data-toasts]>li').forEach((t) => threatwatchToast.tambah(document.importNode(t, true)))
    threatwatchPilihan()
    cariTemuan()
    document.querySelectorAll('[data-massal]').forEach((bilah) => {
      bilah.removeAttribute('data-semua-halaman')
      aturMassal(bilah)
    })
    tombolSemua().forEach((t) => t.getAttribute('aria-pressed') === 'true' && aturRincian(t, true))
    daftarSemula = daftarBlokir?.dataset.daftar
    diperbarui = Date.now()
    lanjutkan()
    return r.url
  }
  const gagal = (galat) => threatwatchToast.galat('Belum berhasil', galat instanceof TypeError ? 'Sambungan terputus. Coba lagi.' : galat.message)

  // Halaman Blokir: berpindah halaman, menyaring, dan mencari hanya mengganti daftarnya.
  const bukaDaftar = async (alamat) => {
    const isi = document.querySelector('[data-bagian=aktif]')
    const ini = urutan + 1
    isi.setAttribute('aria-busy', true)
    try {
      const jadi = await muat(alamat)
      if (!jadi) return
      history.replaceState(null, '', jadi)
      const kartu = isi.closest('.kartu')
      if (kartu.getBoundingClientRect().top < 58) kartu.scrollIntoView() // tertutup kepala halaman
    } catch (galat) {
      gagal(galat)
    } finally {
      if (ini === urutan) isi.removeAttribute('aria-busy')
    }
  }
  const cariBlokir = document.querySelector('[data-cari-blokir]')
  if (cariBlokir) {
    let menunggu
    const cari = () => {
      clearTimeout(menunggu)
      const u = new URL(location.href)
      const kata = cariBlokir.cari.value.trim()
      if (kata === (u.searchParams.get('cari') ?? '')) return
      u.searchParams.delete('halaman')
      kata ? u.searchParams.set('cari', kata) : u.searchParams.delete('cari')
      bukaDaftar(u)
    }
    cariBlokir.addEventListener('input', () => {
      clearTimeout(menunggu)
      menunggu = setTimeout(cari, 300)
    })
    cariBlokir.addEventListener('submit', (e) => {
      e.preventDefault()
      cari()
    })
    document.addEventListener('click', (e) => {
      const tautan = e.target.closest('[data-bagian] :is(.nomor,.saring) a[href]')
      if (!tautan || e.ctrlKey || e.metaKey || e.shiftKey || e.button) return // tab baru tetap bisa
      e.preventDefault()
      bukaDaftar(tautan.href)
    })
  }
  // Begitu ada yang diblokir, dilepas, atau habis masanya, daftarnya ikut diperbarui; sisa waktunya sekali semenit. Ditunda dulu
  // selama sebuah dialog terbuka, "Pilih semua N IP" dipakai, atau tombol di daftarnya sedang ditunjuk, supaya yang ditekan tidak
  // bergeser. Di layar sentuh yang terakhir diketuk terus dianggap ditunjuk, jadi di sana tidak ikut menunda.
  const segarkanDaftar = async () => {
    if (!daftarBlokir || dimuat || (daftarBlokir.dataset.daftar === daftarSemula && Date.now() - diperbarui < 60000)) return
    if (document.querySelector('dialog[open],[data-semua-halaman]') || (matchMedia('(hover:hover)').matches && document.querySelector('[data-baris] :is(button,a,label):hover'))) return
    const jadi = await muat(location.href, {}, true)
    if (jadi) history.replaceState(null, '', jadi) // halaman terakhirnya mungkin sudah kosong
  }

  // Selama paketnya diperbarui atau dikembalikan, dan selama pemeriksaan apa pun, tindakan lain di halaman ini dimatikan, dan peramban
  // meminta konfirmasi sebelum halamannya dimuat ulang atau ditinggalkan. Mengembalikan fungsi yang membukanya lagi.
  const tahan = (e) => {
    e.preventDefault()
    e.returnValue = '' // Chrome dan Safari yang lama
  }
  const kunci = () => {
    const tombol = [...document.querySelectorAll('#isi :is(button:not([type=button]),button[data-dialog],input[type=checkbox]):not(:disabled)')]
    const tautan = [...document.querySelectorAll('#isi a.tombol[href]')].map((a) => [a, a.getAttribute('href')])
    tombol.forEach((t) => { t.disabled = true })
    tautan.forEach(([a]) => {
      a.removeAttribute('href')
      a.setAttribute('aria-disabled', true)
    })
    addEventListener('beforeunload', tahan)
    tunda = Infinity
    return () => {
      tunda = 0
      tombol.forEach((t) => { t.disabled = false })
      tautan.forEach(([a, alamat]) => {
        a.setAttribute('href', alamat)
        a.removeAttribute('aria-disabled')
      })
      document.querySelectorAll('[data-massal]').forEach(aturMassal) // tombolnya mati bila tidak ada yang bisa ditindak
      removeEventListener('beforeunload', tahan)
    }
  }
  // Barisnya mungkin sudah diganti: pengguna papan ketik kembali ke tombol yang sama di isi yang baru.
  const kembaliKe = (f, tombol) => {
    if (document.activeElement !== document.body) return
    const tuju = tombol.isConnected ? tombol : document.querySelector(`#isi form[action="${f.getAttribute('action')}"] button`)
    tuju?.focus({ preventScroll: true })
  }

  // Pemeriksaan: servernya bekerja sedikit demi sedikit, dan halaman ini meminta langkah berikutnya sampai selesai.
  const periksaSitus = async (f) => {
    const kotak = document.querySelector('[data-kemajuan]')
    // Selama berkasnya masih didata, jumlahnya belum diketahui: batangnya bergerak tanpa angka.
    const maju = (persen) => {
      kotak.querySelector('[data-persen]').textContent = persen === null ? '' : `${persen}%`
      persen === null ? kotak.querySelector('progress').removeAttribute('value') : (kotak.querySelector('progress').value = persen)
    }
    maju(null)
    kotak.querySelector('[data-kerja]').textContent = 'Mendata berkas'
    kotak.querySelector('[data-tetap]').hidden = true
    const isi = new FormData(f)
    const tombol = f.querySelector('button')
    const lepas = kunci() // halaman ini yang menjalankannya, jadi meninggalkannya menghentikan pemeriksaan
    kotak.hidden = false
    try {
      for (;;) {
        const r = await fetch(f.action, { method: 'POST', body: isi, headers: { Accept: 'application/json' } })
        if (r.status === 404 || r.status === 419) throw new Error('Sesi berakhir. Masuk lagi lewat link login Anda.')
        const kini = r.ok ? await r.json() : { galat: `Server menjawab ${r.status}. Coba lagi, atau jalankan php artisan threatwatch:scan.` }
        if (kini.galat) throw new Error(kini.galat)
        kotak.querySelector('[data-kerja]').textContent = kini.kerja
        maju(kini.persen)
        if (kini.selesai) break
      }
      await muat(location.href)
    } catch (galat) {
      threatwatchToast.galat('Pemeriksaan terhenti', galat instanceof TypeError ? 'Sambungan terputus. Coba lagi.' : galat.message)
    }
    lepas()
    kotak.hidden = true
    kembaliKe(f, tombol)
  }

  // Formulir [data-lunak]: dikirim tanpa memuat ulang halaman. Pertanyaan ke packagist.org atau GitHub bisa beberapa detik, jadi
  // tombolnya berputar selama itu.
  const kirimLunak = async (f, tombol) => {
    const isi = new FormData(f)
    const alamat = tombol.hasAttribute('formaction') ? tombol.formAction : f.action
    const lepas = kunci()
    tombol.classList.add('sibuk')
    try {
      await muat(alamat, { method: 'POST', body: isi })
    } catch (galat) {
      gagal(galat)
    }
    lepas()
    tombol.classList.remove('sibuk')
    kembaliKe(f, tombol)
  }

  // Prosesnya berjalan di server; halaman ini hanya menanyakannya. Saat paketnya ditukar, jawabannya 503.
  const ikuti = (kotak, lepas) => {
    const tanya = async () => {
      try {
        const r = await fetch(kotak.dataset.tanya, { headers: { Accept: 'application/json' } })
        if (r.status === 404) {
          lepas()
          return threatwatchToast.galat('Sesi berakhir', 'Pembaruannya tetap berjalan. Masuk lagi lewat link login Anda.')
        }
        if (r.ok) {
          const kini = await r.json()
          if (kini.selesai) {
            if (kini.versi !== document.body.dataset.versi) { // Threatwatch sendiri yang berganti, termasuk skrip ini
              lepas()
              return location.reload()
            }
            await muat(location.href)
            lepas()
            document.querySelector('[data-kemajuan]').hidden = true
            const kartu = document.getElementById('pembaruan')
            kartu?.removeAttribute('hidden')
            return kartu?.scrollIntoView({ block: 'nearest' })
          }
          kotak.querySelector('[data-kerja]').textContent = kini.kerja
          kotak.querySelector('[data-persen]').textContent = `${kini.persen}%`
          kotak.querySelector('progress').value = kini.persen
        }
      } catch { /* sambungan putus sebentar: ditanyakan lagi */ }
      setTimeout(tanya, 1000)
    }
    setTimeout(tanya, 700)
  }
  // Halamannya dibuka, atau isinya diganti, saat pembaruannya sedang berjalan.
  let diikuti
  const lanjutkan = () => {
    const pembaruan = document.querySelector('[data-pembaruan]')
    if (!pembaruan || pembaruan === diikuti) return
    diikuti = pembaruan
    ikuti(pembaruan, kunci())
  }
  lanjutkan()

  // Tombol Perbarui, Pasang, dan Kembalikan dikirim tanpa pindah halaman: peramban hanya mau meminta konfirmasi di halaman
  // yang pernah diklik.
  const mulaiProses = async (f, tombol) => {
    const isi = new FormData(f)
    const lepas = kunci()
    tombol.disabled = true
    let jawab
    try {
      const r = await fetch(f.action, { method: 'POST', body: isi, headers: { Accept: 'application/json' } })
      jawab = r.ok ? null : { 404: { message: 'Sesi berakhir. Masuk lagi lewat link login Anda.' }, 419: { message: 'Sesi berakhir. Muat ulang halaman ini.' } }[r.status] ?? await r.json()
    } catch {
      jawab = { message: 'Server tidak menjawab dengan benar. Muat ulang halaman ini untuk melihat keadaannya.' }
    }
    const dialog = f.closest('dialog')
    if (jawab || dialog) tombol.disabled = false // yang di halaman tetap mati sampai prosesnya selesai
    if (jawab) {
      lepas()
      if (jawab.errors?.sandi) { // di sebelah isiannya, karena toast tertutup dialog
        f.sandi.setCustomValidity(jawab.errors.sandi[0])
        f.sandi.addEventListener('input', () => f.sandi.setCustomValidity(''), { once: true })
        return f.sandi.reportValidity()
      }
      dialog?.close()
      return threatwatchToast.galat('Belum dimulai', jawab.message)
    }
    dialog?.close()
    f.reset() // sandinya tidak tertinggal di dialog
    document.getElementById('pembaruan')?.setAttribute('hidden', '')
    const kotak = document.querySelector('[data-kemajuan]')
    kotak.querySelector('[data-kerja]').textContent = 'Memulai'
    kotak.querySelector('[data-persen]').textContent = ''
    kotak.querySelector('progress').removeAttribute('value')
    kotak.querySelector('[data-tetap]').hidden = kotak.hidden = false
    kotak.scrollIntoView({ block: 'center' })
    ikuti(kotak, lepas)
  }

  document.addEventListener('submit', (e) => {
    const f = e.target
    const tombol = e.submitter ?? f.querySelector('button:not([type=button])')
    const kerja = f.matches('[data-periksa-situs]') ? periksaSitus
      : f.matches('[data-lunak]') || tombol?.matches('[data-lunak]') ? kirimLunak
        : f.matches('[data-proses]') ? mulaiProses : null
    if (!kerja) return
    e.preventDefault()
    kerja(f, tombol)
  })

  // Perbarui data otomatis (Pengaturan): server hanya mengirim potongan [data-angka] milik halaman ini.
  const sisi = document.querySelector('[data-angka-langsung]')
  if (sisi) {
    const denyut = nadi.querySelector('.denyut')
    let sibuk = false
    const kabarkan = (putus) => {
      denyut.classList.toggle('putus', Boolean(putus))
      denyut.title = putus || 'Diperbarui setiap 5 detik'
    }
    const segarkan = async () => {
      if (sibuk || document.hidden || Date.now() < tunda) return
      sibuk = true
      try {
        const r = await fetch(sisi.dataset.angkaLangsung, { headers: { 'X-Requested-With': 'XMLHttpRequest' } })
        if (r.status === 404 || r.status === 204) { // sesinya habis, atau dimatikan di Pengaturan
          tunda = Infinity
          kabarkan(r.status === 404 ? 'Sesi berakhir' : 'Dimatikan di Pengaturan')
          if (r.status === 404 && !document.querySelector('[data-langsung]')) threatwatchToast.galat('Sesi berakhir', 'Masuk lagi lewat link login Anda.')
          return
        }
        if (!r.ok) throw new Error(r.status)
        const kiriman = document.createElement('template')
        kiriman.innerHTML = await r.text()
        // Yang punya tombol menunggu selama sedang ditunjuk, supaya barisnya tidak bergeser tepat saat ditekan.
        samakanSemua(angkaServer, 'data-angka', kiriman.content, { lewati: (kotak) => kotak.querySelector('button') && kotak.matches(':hover,:has(:focus-visible)') })
        pakaiTanda(kiriman.content.querySelector('[data-tanda]')?.dataset.tanda)
        await segarkanDaftar()
        kabarkan()
      } catch {
        kabarkan('Sambungan terputus, dicoba lagi setiap 5 detik')
      } finally {
        sibuk = false
      }
    }
    setInterval(segarkan, 5000)
    document.addEventListener('visibilitychange', segarkan) // kembali ke tab ini: langsung yang terbaru
    addEventListener('beforeunload', () => { tunda = Math.max(tunda, Date.now() + 15000) }) // halamannya sedang berganti
    kabarkan()
  }

  // Log Keamanan menyegar sendiri selama halaman terlihat: catatan yang baru masuk, jumlah di tiap tombol jenisnya, dan keadaan IP di
  // baris yang sudah tampil. Yang dikirim server hanya bila ada yang berubah. Selama ada yang dicentang, daftarnya diam: baris yang
  // terdorong keluar halaman akan membawa centangnya.
  const daftar = document.querySelector('[data-langsung]')
  if (!daftar) return
  const jeda = document.querySelector('[data-jeda]')
  const kabar = document.querySelector('[data-kabar]')
  let terakhir = daftar.dataset.langsung
  let jalan = true
  let putus = null
  const keadaan = (tulisan, kelas) => {
    if (kabar.textContent !== tulisan) kabar.textContent = tulisan // role=status: jangan dibacakan ulang
    kabar.className = `denyut kecil ${kelas}`
  }
  const bilahLog = document.getElementById('tw-massal-log')
  const kabarkanKeadaan = () => jalan && bilahLog.hidden ? keadaan('Langsung', '') : keadaan(jalan ? 'Dijeda selama memilih' : 'Dijeda', 'jeda')
  jeda.addEventListener('click', () => {
    jalan = !jalan
    jeda.textContent = jalan ? 'Jeda' : 'Lanjutkan'
    kabarkanKeadaan()
  })
  const pengamat = new MutationObserver(() => putus || kabarkanKeadaan())
  pengamat.observe(bilahLog, { attributeFilter: ['hidden'] })

  const penyegar = setInterval(async () => {
    if (!jalan || !bilahLog.hidden || document.hidden) return
    try {
      const url = new URL(location.href)
      url.searchParams.set('sejak', terakhir)
      const r = await fetch(url, { headers: { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest' } })
      if (r.status === 404) { // session habis: dasbor menjawab 404, dan link loginnya rahasia
        clearInterval(penyegar)
        pengamat.disconnect()
        keadaan('Berhenti', 'putus')
        return threatwatchToast.galat('Sesi berakhir', 'Masuk lagi lewat link login Anda.')
      }
      if (!r.ok) throw new Error(r.status)
      const data = await r.json()
      if (putus) {
        threatwatchToast.tutup(putus)
        putus = null
      }
      kabarkanKeadaan()
      if (data.terakhir === terakhir || !bilahLog.hidden) return // baru saja ada yang dicentang: diambil lagi nanti
      terakhir = data.terakhir
      aturUnduhan(data.jumlah)
      const kiriman = document.createElement('template')
      kiriman.innerHTML = `${data.jenis}<table><tbody data-bagian="kunjungan" data-baris>${data.html}</tbody></table><div class="selubung" data-bagian="nomor">${data.nomor}</div><span class="selubung" data-bagian="cocok">${data.cocok}</span>`
      tanpaBergeser(() => samakanSemua(bagianServer, 'data-bagian', kiriman.content, { sorot: true }))
      document.querySelector('[data-kosong]').hidden = data.jumlah > 0
      aturMassal(bilahLog)
      tombolSemua().forEach((t) => t.getAttribute('aria-pressed') === 'true' && aturRincian(t, true))
    } catch {
      keadaan('Terputus', 'putus')
      putus ??= threatwatchToast.galat('Sambungan terputus', 'Daftar ini mencoba menyegar lagi setiap 5 detik.')
    }
  }, 5000)
})()
