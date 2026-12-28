(() => {
  // Isi [data-angka] seperti yang dikirim server, sebelum diubah skrip di bawah; dipakai "Perbarui data otomatis".
  const angkaServer = new Map([...document.querySelectorAll('[data-angka]')].map((e) => [e, e.cloneNode(true)]))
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
        const ada = [...pilih.options].some((o) => o.value === alasan)
        f.ip.value = buka.dataset.blokir
        tulis.value = ada ? '' : alasan
        if (!alasan) pilih.selectedIndex = 0
        else pilih.value = ada ? alasan : ''
        pilih.dispatchEvent(new Event('change'))
        kosongkan()
        if (!dialog) return f.requestSubmit()
        dialog.showModal()
        f.querySelector('.bahaya').focus()
        return
      }
      if (e.target.closest('[data-periksa]')) return periksa()

      // Ikon di sebelah IP: di halaman Blokir mengisi panelnya lalu langsung memeriksa, di Lalu lintas membuka dialog.
      const cek = e.target.closest('[data-cek-ip]')
      if (!cek) return
      if (dialog) return bukaPemilik(cek.dataset.cekIp)
      f.ip.value = cek.dataset.cekIp
      periksa()
      if (matchMedia('(pointer: fine)').matches) f.ip.focus({ preventScroll: true }) // di ponsel jangan memunculkan papan ketik
      f.scrollIntoView({ block: 'nearest' })
    })

    const bukaPemilik = async (ip) => {
      const kotak = document.getElementById('dialog-pemilik')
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
  document.querySelectorAll('[data-dialog]').forEach((t) => t.addEventListener('click', () => document.getElementById(t.dataset.dialog).showModal()))
  document.querySelectorAll('dialog').forEach((d) => d.addEventListener('click', (e) => {
    if (e.target === d || e.target.closest('[data-tutup]')) d.close()
  }))

  // Halaman Blokir: saring dan cari di daftar yang sudah tampil.
  const saringan = document.querySelector('[data-saring-blokir]')
  if (saringan) {
    const cari = document.querySelector('[data-cari-blokir]')
    const kosong = document.querySelector('[data-blokir-kosong]')
    let jenis = ''
    const saring = () => {
      const kata = cari.value.trim().toLowerCase()
      let ada = 0
      for (const baris of document.getElementById(saringan.dataset.saringBlokir).tBodies[0].rows) {
        baris.hidden = (jenis && !baris.dataset.jenis.split(' ').includes(jenis)) || ![...baris.cells].slice(1, 4).some((s) => s.textContent.toLowerCase().includes(kata))
        ada += !baris.hidden
        if (baris.hidden) baris.querySelector('[data-pilih]').checked = false // yang tidak terlihat tidak ikut ditindak
      }
      kosong.hidden = ada > 0
      document.getElementById(saringan.dataset.saringBlokir).dispatchEvent(new Event('change', { bubbles: true }))
    }
    cari.addEventListener('input', saring)
    saringan.addEventListener('click', (e) => {
      const tombol = e.target.closest('.saring button') // tombol Buka semua ada di bilah yang sama
      if (!tombol) return
      jenis = tombol.value
      saringan.querySelectorAll('.saring button').forEach((b) => b.setAttribute('aria-pressed', b === tombol))
      saring()
    })
  }

  // Halaman Pemeriksaan: cari di daftar temuan, mis. nama folder, lalu Pilih semua hanya mengenai yang tampil.
  const cariTemuan = document.querySelector('[data-cari-temuan]')
  cariTemuan?.addEventListener('input', () => {
    const kata = cariTemuan.value.trim().toLowerCase()
    let ada = 0
    document.querySelectorAll('.temuan>li').forEach((baris) => {
      const kotak = baris.querySelector('[data-pilih]')
      baris.hidden = !`${kotak.dataset.pilih} ${baris.querySelector('p').textContent}`.toLowerCase().includes(kata)
      ada += !baris.hidden
      if (baris.hidden) kotak.checked = false // yang tidak terlihat tidak ikut ditindak
    })
    document.querySelector('[data-temuan-kosong]').hidden = ada > 0
    document.querySelector('.temuan').dispatchEvent(new Event('change', { bubbles: true }))
  })

  // Halaman Blokir dan Pemeriksaan: centang beberapa baris, lalu satu tindakan untuk semuanya dari bilah di bawah daftarnya.
  document.querySelectorAll('[data-massal]').forEach((bilah) => {
    const kartu = bilah.closest('.kartu')
    const semua = kartu.querySelector('[data-pilih-semua]')
    const gabungan = bilah.querySelector('[data-gabungan]')
    const angka = (n) => n.toLocaleString('id-ID')
    const terlihat = () => [...kartu.querySelectorAll(':is(tr,li):not([hidden]) [data-pilih]')]
    // Beberapa disebut namanya; bila banyak, jumlahnya per folder (bila barisnya punya data-induk).
    const sebut = (kena) => {
      if (kena.length <= 5 || !('induk' in kena[0].dataset)) return kena.slice(0, 5).map((k) => k.dataset.pilih).join(', ') + (kena.length > 5 ? `, dan ${angka(kena.length - 5)} lainnya` : '')
      const folder = new Map()
      kena.forEach((k) => folder.set(k.dataset.induk, (folder.get(k.dataset.induk) ?? 0) + 1))
      const urut = [...folder].sort((a, b) => b[1] - a[1])
      return urut.slice(0, 8).map(([nama, n]) => `${nama} (${angka(n)})`).join(', ') + (urut.length > 8 ? `, dan ${angka(urut.length - 8)} folder lain` : '')
    }
    const segarkan = () => {
      const kotak = terlihat()
      const dipilih = kotak.filter((k) => k.checked)
      semua.checked = dipilih.length > 0 && dipilih.length === kotak.length
      semua.indeterminate = dipilih.length > 0 && !semua.checked
      bilah.hidden = !dipilih.length
      bilah.querySelector('[data-jumlah]').textContent = angka(dipilih.length)
      if (gabungan) gabungan.value = dipilih.map((k) => k.value).join()
      bilah.querySelectorAll('[data-tindakan]').forEach((t) => {
        const { kecuali, judul, pesan, sisa } = t.dataset
        const kena = dipilih.filter((k) => !kecuali || !(kecuali in k.dataset))
        t.disabled = !kena.length
        t.dataset.yakin = judul.replace(':n', angka(kena.length))
        if (pesan) t.dataset.catatan = pesan + (kena.length < dipilih.length ? ` ${sisa.replace(':n', angka(dipilih.length - kena.length))}` : '')
        t.dataset[bilah.dataset.massal] = kena.length ? sebut(kena) : ''
      })
    }
    const aturSemua = (centang) => terlihat().forEach((k) => { k.checked = centang })
    kartu.addEventListener('change', (e) => {
      if (e.target === semua) aturSemua(semua.checked)
      segarkan()
    })
    bilah.querySelector('[data-batal-pilih]').addEventListener('click', () => {
      aturSemua(false)
      segarkan()
      semua.focus()
    })
    segarkan()
  })

  // Lalu lintas: satu baris per kejadian, isi lengkapnya dibuka dengan tombol panah.
  const rincian = (baris, buka) => {
    baris.classList.toggle('buka', buka)
    baris.querySelector('[data-rincian]').setAttribute('aria-expanded', buka)
  }
  const bukaSemua = document.querySelector('[data-semua-rincian]')
  const tombolSemua = [...document.querySelectorAll('[data-semua-rincian]')]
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
    tombolSemua.forEach((t) => lingkup(t).querySelector('tr.buka') || tandai(t, false))
  })
  tombolSemua.forEach((tombol) => tombol.addEventListener('click', () => {
    const buka = tombol.getAttribute('aria-pressed') !== 'true'
    tandai(tombol, buka)
    lingkup(tombol).querySelectorAll('[data-rincian]').forEach((b) => rincian(b.closest('tr'), buka))
  }))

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
    if (ke !== Number(isian.defaultValue)) location.href = isian.dataset.lompat.replace('987654321', ke)
  })

  // Unduhan: tidak bisa lebih dari catatan yang ada, juga setelah daftarnya bertambah.
  const aturUnduhan = (jumlah) => {
    const menu = document.getElementById('tw-unduh')
    if (!menu) return
    menu.querySelectorAll('[data-banyak]').forEach((a) => { a.hidden = Number(a.dataset.banyak) > jumlah })
    menu.querySelector('[name=banyak]').max = jumlah
    menu.querySelector('[data-maks]').textContent = jumlah.toLocaleString('id')
  }

  // Pemeriksaan: servernya bekerja sedikit demi sedikit, dan halaman ini meminta langkah berikutnya sampai selesai.
  document.querySelector('[data-periksa-situs]')?.addEventListener('submit', async (e) => {
    e.preventDefault()
    const formulir = e.currentTarget
    const kotak = document.querySelector('[data-kemajuan]')
    // Selama berkasnya masih didata, jumlahnya belum diketahui: batangnya bergerak tanpa angka.
    const maju = (persen) => {
      kotak.querySelector('[data-persen]').textContent = persen === null ? '' : `${persen}%`
      persen === null ? kotak.querySelector('progress').removeAttribute('value') : (kotak.querySelector('progress').value = persen)
    }
    maju(null)
    const lepas = kunci() // halaman ini yang menjalankannya, jadi meninggalkannya menghentikan pemeriksaan
    kotak.hidden = false
    const isi = new FormData(formulir)
    try {
      for (;;) {
        const r = await fetch(formulir.action, { method: 'POST', body: isi, headers: { Accept: 'application/json' } })
        if (r.status === 404 || r.status === 419) throw new Error('Sesi berakhir. Masuk lagi lewat link login Anda.')
        const kini = r.ok ? await r.json() : { galat: `Server menjawab ${r.status}. Coba lagi, atau jalankan php artisan threatwatch:scan.` }
        if (kini.galat) throw new Error(kini.galat)
        kotak.querySelector('[data-kerja]').textContent = kini.kerja
        maju(kini.persen)
        if (kini.selesai) {
          lepas()
          return location.reload()
        }
      }
    } catch (galat) {
      lepas()
      kotak.hidden = true
      threatwatchToast.galat('Pemeriksaan terhenti', galat instanceof TypeError ? 'Sambungan terputus. Coba lagi.' : galat.message)
    }
  })

  // Pertanyaan ke packagist.org atau GitHub bisa beberapa detik: tombolnya berputar, dan tidak bisa ditekan dua kali.
  document.querySelectorAll('[data-sekali]').forEach((f) => f.addEventListener('submit', () => {
    const tombol = f.querySelector('button')
    tombol.classList.add('sibuk')
    setTimeout(() => { tombol.disabled = true }) // setelah formulirnya terkirim
  }))

  // Selama paketnya diperbarui atau dikembalikan, dan selama pemeriksaan, tindakan lain di halaman ini dimatikan, dan
  // peramban meminta konfirmasi sebelum halamannya dimuat ulang atau ditinggalkan. Mengembalikan fungsi yang membukanya lagi.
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
      removeEventListener('beforeunload', tahan)
    }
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
            lepas()
            return location.reload()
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
  const pembaruan = document.querySelector('[data-pembaruan]')
  if (pembaruan) ikuti(pembaruan, kunci())

  // Tombol Perbarui, Pasang, dan Kembalikan dikirim tanpa pindah halaman: peramban hanya mau meminta konfirmasi di halaman
  // yang pernah diklik.
  document.querySelectorAll('[data-proses]').forEach((f) => f.addEventListener('submit', async (e) => {
    if (e.submitter?.hasAttribute('formaction')) return // Batal
    e.preventDefault()
    const isi = new FormData(f)
    const tombol = e.submitter ?? f.querySelector('button:not([type=button])')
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
    if (jawab) {
      lepas()
      tombol.disabled = false
      if (jawab.errors?.sandi) { // di sebelah isiannya, karena toast tertutup dialog
        f.sandi.setCustomValidity(jawab.errors.sandi[0])
        f.sandi.addEventListener('input', () => f.sandi.setCustomValidity(''), { once: true })
        return f.sandi.reportValidity()
      }
      dialog?.close()
      return threatwatchToast.galat('Belum dimulai', jawab.message)
    }
    dialog?.close()
    document.getElementById('pembaruan')?.setAttribute('hidden', '')
    const kotak = document.querySelector('[data-kemajuan]')
    kotak.querySelector('[data-kerja]').textContent = 'Memulai'
    kotak.querySelector('progress').removeAttribute('value')
    kotak.querySelector('[data-tetap]').hidden = kotak.hidden = false
    kotak.scrollIntoView({ block: 'center' })
    ikuti(kotak, lepas)
  }))

  // Perbarui data otomatis (Pengaturan): server hanya mengirim potongan [data-angka] milik halaman ini. Yang diganti hanya yang
  // berbeda dari kiriman sebelumnya, jadi balon grafik, tabel yang dibuka, dan pilihan di layar tidak terganggu.
  const samakan = (kini, lama, baru) => {
    if (lama.isEqualNode(baru)) return
    if (lama.nodeName !== baru.nodeName) return kini.replaceWith(document.importNode(baru, true))
    if (lama.nodeType === Node.TEXT_NODE) {
      kini.data = baru.data
      return
    }
    for (const { name } of [...lama.attributes, ...baru.attributes]) {
      const nilai = baru.getAttribute(name)
      if (lama.getAttribute(name) === nilai) continue
      nilai === null ? kini.removeAttribute(name) : kini.setAttribute(name, nilai)
    }
    if (lama.childNodes.length !== baru.childNodes.length) return kini.replaceChildren(...document.importNode(baru, true).childNodes)
    const isi = [...kini.childNodes]
    lama.childNodes.forEach((anak, i) => samakan(isi[i], anak, baru.childNodes[i]))
  }
  const sisi = document.querySelector('[data-angka-langsung]')
  if (sisi) {
    const denyut = nadi.querySelector('.denyut')
    const daftarBlokir = document.querySelector('[data-daftar]')
    const daftarSemula = daftarBlokir?.dataset.daftar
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
        for (const [kotak, lama] of angkaServer) {
          const baru = kiriman.content.querySelector(`[data-angka="${kotak.dataset.angka}"]`)
          // Yang punya tombol menunggu selama sedang ditunjuk, supaya barisnya tidak bergeser tepat saat ditekan.
          if (!baru || (kotak.querySelector('button') && kotak.matches(':hover,:has(:focus-visible)'))) continue
          samakan(kotak, lama, baru)
          angkaServer.set(kotak, baru)
        }
        // Session-nya mungkin baru dibuat lagi oleh "Ingat saya": formulir yang sudah terbuka ikut memakai token yang baru.
        const tanda = kiriman.content.querySelector('[data-tanda]')?.dataset.tanda
        if (tanda) document.querySelectorAll('[name=_token]').forEach((i) => { i.value = tanda })
        if (daftarBlokir) document.querySelector('[data-daftar-baru]').hidden = daftarBlokir.dataset.daftar === daftarSemula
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

  // Lalu lintas menyegar sendiri selama halaman terlihat.
  const daftar = document.querySelector('[data-langsung]')
  if (!daftar) return
  const jeda = document.querySelector('[data-jeda]')
  const kabar = document.querySelector('[data-kabar]')
  let terakhir = Number(daftar.dataset.terakhir)
  let jalan = true
  let putus = null
  const keadaan = (tulisan, kelas) => {
    if (kabar.textContent !== tulisan) kabar.textContent = tulisan // role=status: jangan dibacakan ulang
    kabar.className = `denyut kecil ${kelas}`
  }
  jeda.addEventListener('click', () => {
    jalan = !jalan
    jeda.textContent = jalan ? 'Jeda' : 'Lanjutkan'
    keadaan(jalan ? 'Langsung' : 'Dijeda', jalan ? '' : 'jeda')
  })

  const penyegar = setInterval(async () => {
    if (!jalan || document.hidden) return
    try {
      const url = new URL(location.href)
      url.searchParams.set('sejak', terakhir)
      const r = await fetch(url, { headers: { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest' } })
      if (r.status === 404) { // session habis: dasbor menjawab 404, dan link loginnya rahasia
        clearInterval(penyegar)
        keadaan('Berhenti', 'putus')
        return threatwatchToast.galat('Sesi berakhir', 'Masuk lagi lewat link login Anda.')
      }
      if (!r.ok) throw new Error(r.status)
      const data = await r.json()
      if (putus) {
        threatwatchToast.tutup(putus)
        putus = null
      }
      if (jalan) keadaan('Langsung', '')
      if (data.terakhir === terakhir) return
      terakhir = data.terakhir
      aturUnduhan(data.jumlah)
      document.querySelector('[data-kosong]')?.remove()
      daftar.insertAdjacentHTML('afterbegin', data.html)
      if (bukaSemua.getAttribute('aria-pressed') === 'true') daftar.querySelectorAll('tr:not(.buka)').forEach((b) => rincian(b, true))
      while (daftar.rows.length > Number(daftar.dataset.batas)) daftar.lastElementChild.remove()
      const nomor = document.querySelector('[data-nomor]')
      if (!nomor) daftar.closest('.kartu').insertAdjacentHTML('beforeend', data.nomor)
      else if (!nomor.contains(document.activeElement)) nomor.outerHTML = data.nomor
    } catch {
      keadaan('Terputus', 'putus')
      putus ??= threatwatchToast.galat('Sambungan terputus', 'Daftar ini mencoba menyegar lagi setiap 5 detik.')
    }
  }, 5000)
})()
