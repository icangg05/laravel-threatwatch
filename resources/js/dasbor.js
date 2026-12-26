(() => {
  document.querySelector('[data-ganti-tema]').addEventListener('click', () => threatwatchTema.ganti())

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

  // Dialog "Blokir IP": dibuka tombol [data-blokir="IP"], alasannya ditebak dari kejadiannya.
  const dialog = document.getElementById('dialog-blokir')
  const f = dialog.querySelector('form')
  const pilih = f.querySelector('#tw-pilih-alasan')
  const tulis = f.querySelector('#tw-tulis-alasan')
  const pemilik = f.querySelector('[data-pemilik]')

  const gantiAlasan = () => {
    const sendiri = pilih.value === ''
    tulis.hidden = tulis.disabled = !sendiri
    pilih.name = sendiri ? '' : 'alasan'
    if (sendiri && dialog.open) tulis.focus()
  }
  pilih.addEventListener('change', gantiAlasan)

  document.addEventListener('click', async (e) => {
    const buka = e.target.closest('[data-blokir]')
    if (buka) {
      f.ip.value = buka.dataset.blokir
      const alasan = buka.dataset.alasan || ''
      const ada = [...pilih.options].some((o) => o.value === alasan)
      tulis.value = ada ? '' : alasan
      if (!alasan) pilih.selectedIndex = 0
      else pilih.value = ada ? alasan : ''
      gantiAlasan()
      pemilik.textContent = ''
      dialog.showModal()
      return
    }
    if (e.target.closest('[data-tutup]')) dialog.close()

    if (e.target.closest('[data-periksa]')) {
      if (!f.ip.value) return f.ip.focus()
      pemilik.textContent = 'Memeriksa…'
      try {
        const r = await fetch(dialog.dataset.pemilik + '?ip=' + encodeURIComponent(f.ip.value.trim()), { headers: { Accept: 'application/json' } })
        pemilik.textContent = (await r.json()).pemilik || 'Alamat IP tidak benar'
      } catch {
        pemilik.textContent = 'Tidak bisa diperiksa sekarang'
      }
    }
  })

  // Lalu lintas menyegar sendiri selama halaman terlihat.
  const daftar = document.querySelector('[data-langsung]')
  if (!daftar) return
  const jeda = document.querySelector('[data-jeda]')
  const kabar = document.querySelector('[data-kabar]')
  let terakhir = Number(daftar.dataset.terakhir)
  let jalan = true
  jeda.addEventListener('click', () => {
    jalan = !jalan
    jeda.textContent = jalan ? 'Jeda' : 'Lanjutkan'
    kabar.textContent = jalan ? 'Menyegar sendiri' : 'Dijeda'
  })

  setInterval(async () => {
    if (!jalan || document.hidden) return
    try {
      const url = new URL(location.href)
      url.searchParams.set('sejak', terakhir)
      const r = await fetch(url, { headers: { Accept: 'application/json' } })
      if (r.status === 401) return location.reload() // session habis: ke halaman masuk
      if (!r.ok) throw new Error(r.status)
      const data = await r.json()
      kabar.textContent = 'Menyegar sendiri'
      if (data.terakhir === terakhir) return
      terakhir = data.terakhir
      document.querySelector('[data-kosong]')?.remove()
      daftar.insertAdjacentHTML('afterbegin', data.html)
      while (daftar.rows.length > 200) daftar.lastElementChild.remove()
    } catch {
      kabar.textContent = 'Sambungan terputus, mencoba lagi…'
    }
  }, 5000)
})()
