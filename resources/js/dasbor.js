(() => {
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
    f.ip.addEventListener('input', () => { pemilik.textContent = '' })

    document.addEventListener('click', async (e) => {
      const buka = e.target.closest('[data-blokir]')
      if (buka) {
        const alasan = buka.dataset.alasan || ''
        const ada = [...pilih.options].some((o) => o.value === alasan)
        f.ip.value = buka.dataset.blokir
        tulis.value = ada ? '' : alasan
        if (!alasan) pilih.selectedIndex = 0
        else pilih.value = ada ? alasan : ''
        pilih.dispatchEvent(new Event('change'))
        pemilik.textContent = ''
        if (!dialog) return f.requestSubmit()
        dialog.showModal()
        f.querySelector('.bahaya').focus()
        return
      }
      if (e.target.closest('[data-periksa]')) {
        if (!f.ip.value) return f.ip.focus()
        pemilik.textContent = 'Memeriksa…'
        try {
          const r = await fetch(f.dataset.pemilikIp + '?ip=' + encodeURIComponent(f.ip.value.trim()), { headers: { Accept: 'application/json' } })
          pemilik.textContent = (await r.json()).pemilik || 'Alamat IP tidak benar'
        } catch {
          pemilik.textContent = 'Tidak bisa diperiksa sekarang'
        }
      }
    })
  }

  // Formulir [data-yakin] baru dikirim setelah disetujui di dialog konfirmasi.
  const yakin = document.getElementById('dialog-yakin')
  if (yakin) {
    const ya = yakin.querySelector('[data-ya]')
    let kirim
    document.addEventListener('submit', (e) => {
      if (!e.target.matches('[data-yakin]')) return
      e.preventDefault()
      kirim = e.target
      const isi = Object.fromEntries(new FormData(kirim))
      isi.lama = kirim.lama?.selectedOptions[0].text
      isi.catatan = 'Seluruh situs tertutup bagi IP ini. Anda bisa melepasnya kapan saja.'
      yakin.querySelectorAll('[data-isi]').forEach((d) => {
        d.textContent = kirim.dataset[d.dataset.isi] ?? isi[d.dataset.isi] ?? ''
        if (d.matches('dd')) d.parentElement.hidden = !d.textContent // usulan belum punya lama blokir
      })
      yakin.querySelector('h2').textContent = kirim.dataset.yakin
      ya.textContent = kirim.dataset.tombol
      ya.className = kirim.dataset.warna ?? 'bahaya'
      ya.disabled = false
      yakin.showModal()
    })
    ya.addEventListener('click', () => {
      ya.disabled = true
      kirim.submit()
    })
  }

  // Salin isi sebuah isian. Tanpa https, clipboard peramban tidak tersedia, jadi dipakai cara lama.
  document.querySelector('[data-salin]')?.addEventListener('click', async (e) => {
    const tombol = e.currentTarget
    const isian = document.getElementById(tombol.dataset.salin)
    try {
      await navigator.clipboard.writeText(isian.value)
    } catch {
      isian.select()
      document.execCommand('copy')
    }
    tombol.setAttribute('aria-pressed', true)
    tombol.title = 'Tersalin'
    setTimeout(() => {
      tombol.setAttribute('aria-pressed', false)
      tombol.title = 'Salin'
    }, 2000)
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
        baris.hidden = (jenis && !baris.dataset.jenis.split(' ').includes(jenis)) || ![...baris.cells].slice(0, 3).some((s) => s.textContent.toLowerCase().includes(kata))
        ada += !baris.hidden
      }
      kosong.hidden = ada > 0
    }
    cari.addEventListener('input', saring)
    saringan.addEventListener('click', (e) => {
      const tombol = e.target.closest('button')
      if (!tombol) return
      jenis = tombol.value
      saringan.querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', b === tombol))
      saring()
    })
  }

  // Lalu lintas: satu baris per kejadian, isi lengkapnya dibuka dengan tombol panah.
  const rincian = (baris, buka) => {
    baris.classList.toggle('buka', buka)
    baris.querySelector('[data-rincian]').setAttribute('aria-expanded', buka)
  }
  const bukaSemua = document.querySelector('[data-semua-rincian]')
  document.addEventListener('click', (e) => {
    const baris = e.target.closest('[data-rincian]')?.closest('tr')
    if (baris) rincian(baris, !baris.classList.contains('buka'))
  })
  // Di dalam kartu (halaman Blokir) hanya membuka baris kartu itu.
  document.querySelectorAll('[data-semua-rincian]').forEach((tombol) => tombol.addEventListener('click', () => {
    const buka = tombol.getAttribute('aria-pressed') !== 'true'
    tombol.setAttribute('aria-pressed', buka)
    tombol.querySelector('span').textContent = buka ? 'Tutup semua' : 'Buka semua'
    ;(tombol.closest('.kartu') ?? document).querySelectorAll('[data-rincian]').forEach((b) => rincian(b.closest('tr'), buka))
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
      const r = await fetch(url, { headers: { Accept: 'application/json' } })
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
