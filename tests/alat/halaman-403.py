"""Setelah mengubah resources/views/ditolak.blade.php atau tulisannya di Penjaga.php, jalankan dari folder paket:

  docker run --rm -u $(id -u):$(id -g) -e HOME=/tmp -v "$PWD":/p -w /p python:3.12-slim \\
    sh -c "pip install -q --user fonttools brotli && python tests/alat/halaman-403.py"

Membuat font kecil berisi huruf yang dipakai saja (resources/css/blokir.css dan tolak.css), lalu menyalin halamannya ke
stubs/htaccess.txt. Satu baris .htaccess paling panjang 8192 karakter; HtaccessTest menjaganya.
"""
import re,io,base64
from pathlib import Path
from fontTools.ttLib import TTFont
from fontTools.ttLib.scaleUpem import scale_upem
from fontTools import subset
from fontTools.varLib import instancer
P=str(Path(__file__).resolve().parents[2])+'/'
pesan=re.findall(r"self::tolak\(\$request, (\d+), '([^']+)', '([^']+)'",open(P+'src/Http/Middleware/Penjaga.php').read())
def buat(teks,wght,upem,kern):
    f=instancer.instantiateVariableFont(TTFont(P+'resources/fonts/roboto.woff2',recalcTimestamp=False),{'wght':wght},overlap=instancer.OverlapMode.KEEP_AND_DONT_SET_FLAGS)
    scale_upem(f,upem)
    o=subset.Options(); o.hinting=False; o.layout_features=['kern'] if kern else []; o.name_IDs=[]; o.notdef_outline=False
    s=subset.Subsetter(o); s.populate(text=teks); s.subset(f)
    for t in list(f.keys()):
        if t in ('STAT','DSIG','gasp','meta','GDEF') or (t in('GPOS','GSUB') and not kern): del f[t]
    f['cmap'].tables=[t for t in f['cmap'].tables if t.format==4][:1]
    f['head'].created=f['head'].modified=0 # hasilnya selalu sama
    f.flavor='woff2'; b=io.BytesIO(); f.save(b)
    return base64.b64encode(b.getvalue()).decode()
u=lambda *s:''.join(sorted(set(''.join(s))))
def css(xs,upem,kern):
    return ''.join("@font-face{font-family:TW;%ssrc:url(data:font/woff2;base64,%s)}\n"%(w,buat(t,g,upem,kern)) for w,g,t in (('',400,u(*[x[0]+x[2] for x in xs],'Kode ')),('font-weight:700;',700,u(*[x[1] for x in xs]))))
for nama,xs,upem,kern in (('blokir',pesan[:1],512,False),('tolak',pesan[1:],1000,True)):
    open(P+f'resources/css/{nama}.css','w').write(css(xs,upem,kern))

# Salin view-nya ke stubs/htaccess.txt sebagai satu baris.
v=open(P+'resources/views/ditolak.blade.php').read(); v=re.sub(r'\{\{--.*?--\}\}\n','',v,flags=re.S)
m=re.search(r"403, '(Akses dibatasi)', '([^']+)'",open(P+'src/Http/Middleware/Penjaga.php').read())
v=re.sub(r'\{!! .*? !!\}\n',lambda _:open(P+'resources/css/blokir.css').read(),v); v=v.replace('{{ $judul }}',m[1]).replace('{{ $pesan }}',m[2]).replace('{{ $status }}','403'); v=re.sub(r'\n\s*','',v)
assert '"' not in v and '%{' not in v and '$' not in v
s=open(P+'stubs/htaccess.txt').read(); open(P+'stubs/htaccess.txt','w').write(re.sub(r'ErrorDocument 403 ".*"\n',lambda _:'ErrorDocument 403 "'+v+'"\n',s)); print(len(v),'byte')
