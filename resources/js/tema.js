// Di <head>, sebelum halaman digambar. Urutan: pilihan lewat tombol di dasbor, tema aplikasi, lalu terang.
window.threatwatchTema = ((atur) => {
  const KUNCI = 'threatwatch.tema'
  const simpanan = (k) => { try { return localStorage.getItem(k) } catch { return null } }

  const aplikasi = () => {
    if (atur.tema !== 'ikut') return atur.tema === 'gelap' ? 'gelap' : 'terang'
    for (const k of atur.kunci) {
      const nilai = (simpanan(k) || '').replace(/"/g, '').toLowerCase()
      if (nilai === 'dark' || nilai === 'gelap') return 'gelap'
      if (nilai === 'light' || nilai === 'terang' || nilai === 'default') return 'terang'
      // Aplikasinya sendiri mengikuti perangkat, jadi dasbor ikut.
      if (nilai === 'system' || nilai === 'auto') return matchMedia('(prefers-color-scheme: dark)').matches ? 'gelap' : 'terang'
    }
    return 'terang'
  }

  const terapkan = () => { document.documentElement.dataset.tema = simpanan(KUNCI) || aplikasi() }
  terapkan()
  addEventListener('storage', terapkan)

  return {
    ganti() {
      const baru = document.documentElement.dataset.tema === 'gelap' ? 'terang' : 'gelap'
      // Sama dengan tema aplikasi: kembali mengikutinya.
      try { baru === aplikasi() ? localStorage.removeItem(KUNCI) : localStorage.setItem(KUNCI, baru) } catch {}
      document.documentElement.dataset.tema = baru
    },
  }
})(THREATWATCH)
