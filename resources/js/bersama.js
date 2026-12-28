// Dipakai dasbor dan halaman masuk: ganti tema, tampilkan kata sandi, dan toast.
document.querySelector('[data-ganti-tema]').addEventListener('click', () => threatwatchTema.ganti())

document.addEventListener('click', (e) => {
  const tombol = e.target.closest('[data-lihat]')
  if (!tombol) return
  const isian = document.getElementById(tombol.getAttribute('aria-controls'))
  const lihat = tombol.getAttribute('aria-pressed') !== 'true'
  if (isian.matches('.samar')) isian.classList.toggle('lihat', lihat) // sengaja bukan type=password (sandi.blade.php)
  else isian.type = lihat ? 'text' : 'password'
  tombol.setAttribute('aria-pressed', lihat)
  tombol.title = lihat ? 'Sembunyikan' : 'Tampilkan'
  tombol.setAttribute('aria-label', tombol.getAttribute('aria-label').replace(/^\S+/, tombol.title))
})

// Toast bertumpuk di atas tengah: yang terbaru paling depan, melebar saat ditunjuk, dan digeser ke atas untuk menutup.
// Kabar baik hilang sendiri; galat menunggu ditutup.
window.threatwatchToast = (() => {
  const wadah = document.querySelector('[data-toasts]')
  const semua = () => [...wadah.querySelectorAll(':scope > .toast:not(.pergi)')].reverse()

  const susun = () => {
    let tinggi = 0
    wadah.classList.add('ukur') // tinggi aslinya, bukan tinggi saat bertumpuk
    semua().forEach((t, i) => {
      if (!i) wadah.style.setProperty('--depan', `${t.offsetHeight}px`)
      t.classList.toggle('depan', !i)
      t.style.setProperty('--i', i)
      t.style.setProperty('--geser', `${tinggi}px`)
      t.style.zIndex = 10 - i
      t.classList.toggle('belakang', i > 2)
      tinggi += t.offsetHeight + 10
    })
    wadah.style.setProperty('--tinggi', `${tinggi}px`)
    wadah.classList.remove('ukur')
  }
  const tutup = (toast) => {
    toast.classList.add('pergi')
    susun()
    setTimeout(() => toast.remove(), 300)
  }
  const pasang = (toast) => {
    if (toast.matches('.baik')) {
      const nanti = () => setTimeout(() => (wadah.matches(':hover, :focus-within') ? nanti() : tutup(toast)), 5000)
      nanti()
    }
    let mulai = null
    toast.addEventListener('pointerdown', (e) => {
      if (e.target.closest('button')) return
      mulai = e.clientY
      toast.setPointerCapture(e.pointerId)
    })
    toast.addEventListener('pointermove', (e) => mulai !== null && toast.style.setProperty('--tarik', `${Math.min(0, e.clientY - mulai)}px`))
    const lepas = (e) => {
      if (mulai === null) return
      mulai - e.clientY > 30 ? tutup(toast) : toast.style.removeProperty('--tarik')
      mulai = null
    }
    toast.addEventListener('pointerup', lepas)
    toast.addEventListener('pointercancel', lepas)
  }

  wadah.addEventListener('click', (e) => e.target.closest('[data-tutup-toast]') && tutup(e.target.closest('.toast')))
  wadah.classList.add('siap')
  semua().forEach(pasang)
  susun()
  document.fonts?.ready.then(susun)

  const tambah = (toast) => {
    wadah.append(toast)
    pasang(toast)
    susun()
    return toast
  }

  return {
    tutup,
    tambah, // kiriman server dari halaman yang diambil tanpa memuat ulang
    galat(judul, pesan) {
      const toast = wadah.querySelector('template').content.firstElementChild.cloneNode(true)
      toast.querySelector('b').textContent = judul
      toast.querySelector('p').textContent = pesan
      return tambah(toast)
    },
  }
})()
