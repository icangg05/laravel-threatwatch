{{--
  Halaman penolakan: satu layar tanpa gulir (jangan pakai overflow:hidden, karena mematikan tarik-untuk-menyegarkan di
  ponsel), dan tidak memuat apa pun dari luar karena semua permintaan IP-nya ditolak.
  Versi 403-nya juga ditulis di stubs/htaccess.txt untuk halaman yang dijawab Apache tanpa PHP. Karena itu di sini jangan
  pakai tanda kutip dua, dan tulis "50% {" dengan spasi: Apache membaca % yang langsung diikuti kurung sebagai variabel.
  Satu baris .htaccess paling panjang 8192 karakter, jadi font yang ditanam (blokir.css) hanya berisi huruf yang dipakai
  halaman ini. Mengubah tulisannya berarti membuat ulang font itu; huruf yang tidak ada memakai font bawaan perangkat.
--}}
<!DOCTYPE html>
<html lang='id'>
<meta charset='utf-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'>
<title>{{ $judul }}</title>
<style>
{!! Threatwatch\Tampilan::berkas("css/$font.css") !!}
*{box-sizing:border-box;margin:0}
html{height:100%;background:#11263e}
body{height:100vh;height:100dvh;display:grid;grid-template-columns:minmax(0,33rem);place-content:center;justify-items:center;gap:min(1.8vh,14px);padding:16px 22px;text-align:center;color:#fff;background:radial-gradient(90% 60% at 50% 0,#24568c,transparent 70%),radial-gradient(80% 45% at 50% 100%,#12495a,transparent 70%),#11263e;font:clamp(14px,2.1vh,16px)/1.55 TW,system-ui,sans-serif}
svg{height:min(46vh,340px);max-width:100%;overflow:visible}
h1{font-size:clamp(21px,3.7vh,31px);line-height:1.2;text-wrap:balance}
p{color:#c9d7e8;text-wrap:pretty}
small{padding:3px 12px;border-radius:4px;background:rgb(255 255 255/.1);color:#c9d7e8;font-size:13px}
svg *{transform-box:fill-box;transform-origin:center}
.awan{animation:awan 7s ease-in-out infinite alternate}
.hujan path{opacity:0;animation:hujan 1.5s linear infinite}
.tubuh{transform-origin:bottom;animation:hela 4.5s ease-in-out infinite}
.mata{animation:kedip 4.5s infinite}
.air{opacity:0;transform-origin:top;animation:air 3s ease-in infinite}
.riak{opacity:0;animation:riak 3s ease-out infinite}
.dua{animation-delay:1.5s}
@keyframes awan{from {transform:translateX(-5px)} to {transform:translateX(5px)}}
@keyframes hujan{0% {opacity:0;transform:translateY(-6px)} 20% {opacity:.8} 80% {opacity:.5} 100% {opacity:0;transform:translateY(46px)}}
@keyframes hela{0%,100% {transform:none} 45% {transform:scale(1.025,.965)} 62% {transform:none} 68%,76% {transform:translateX(-1.5px)} 72%,80% {transform:translateX(1.5px)}}
@keyframes kedip{0%,44%,52%,100% {transform:none} 48% {transform:scaleY(.12)}}
@keyframes air{0% {opacity:0;transform:scale(.2)} 25% {opacity:1;transform:none} 45% {opacity:1;transform:translateY(6px)} 92% {opacity:1;transform:translateY(70px)} 100% {opacity:0;transform:translateY(74px)}}
@keyframes riak{0% {opacity:.9;transform:scale(.15)} 60%,100% {opacity:0;transform:none}}
@media(max-height:460px) and (min-width:560px){body{grid-template:1fr auto 1fr/auto minmax(0,23rem);justify-items:start;text-align:left;column-gap:30px;align-content:center}svg{grid-row:1/4;height:min(84vh,320px)}h1{align-self:end}small{align-self:start}}
@media(prefers-reduced-motion:reduce){svg *{animation:none!important}.air{opacity:1}}
</style>
<svg viewBox='0 0 240 236' fill='none' aria-hidden='true'>
<g class='hujan' stroke='#8fc4f5' stroke-width='2.6' stroke-linecap='round'>
<path d='M66 80v11'/><path d='M88 78v11' style='animation-delay:-.9s'/><path d='M108 80v11' style='animation-delay:-.4s'/><path d='M134 78v11' style='animation-delay:-1.2s'/><path d='M154 80v11' style='animation-delay:-.65s'/><path d='M176 78v11' style='animation-delay:-.2s'/>
</g>
<g stroke='#8fc4f5' stroke-width='2'><ellipse class='riak' cx='102' cy='222' rx='34' ry='6'/><ellipse class='riak dua' cx='138' cy='222' rx='34' ry='6'/></g>
<ellipse cx='120' cy='222' rx='58' ry='7' fill='#7db7ef' opacity='.28'/>
<g class='tubuh'>
<path d='M120 100l48 17v37c0 33-21 54-48 66-27-12-48-33-48-66v-37z' fill='#e6eef8'/>
<path d='M120 100l48 17v37c0 33-21 54-48 66z' fill='#c3d3e7'/>
<path d='M93 142l15-7M147 142l-15-7M107 183q13-13 26 0' stroke='#1b3350' stroke-width='4' stroke-linecap='round'/>
<g fill='#1b3350'><ellipse class='mata' cx='102' cy='154' rx='5' ry='6'/><ellipse class='mata' cx='138' cy='154' rx='5' ry='6'/></g>
</g>
<g fill='#5cb3ff'><path class='air' d='M102 158c4 6 6 9 6 12a6 6 0 0 1-12 0c0-3 2-6 6-12z'/><path class='air dua' d='M138 158c4 6 6 9 6 12a6 6 0 0 1-12 0c0-3 2-6 6-12z'/></g>
<g class='awan'><clipPath id='a'><path id='b' d='M76 76a22 22 0 0 1-2-44 34 34 0 0 1 64-10 27 27 0 0 1 32 54z'/></clipPath><use href='#b' fill='#6f8cad'/><path d='M50 24a34 34 0 0 0 34 34h110v24H50z' fill='#5b7898' clip-path='url(#a)'/></g>
</svg>
<h1>{{ $judul }}</h1>
<p>{{ $pesan }}</p>
<small>Kode {{ $status }}</small>
</html>
