<?php

namespace Threatwatch;

use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;

/**
 * Mengenali pola serangan di alamat, query, User-Agent, dan isi kiriman. Polanya sengaja sempit: teks biasa seperti
 * "O'Brien", "'satu' dan \"dua\"", atau "sistem (PPID)" tidak boleh dianggap serangan. Setiap pola baru wajib disertai
 * contoh di tests/DetektorTest.php, baik yang harus kena maupun yang tidak.
 */
final class Detektor
{
  /** Nama aturan untuk dasbor; sekaligus alasan blokir (paling panjang 50 huruf). */
  public const LABEL = [
    'wordpress' => 'Cari celah WordPress',
    'webshell' => 'Cari webshell (cache.php, dll)',
    'rahasia' => 'Cari file rahasia (.env, .git)',
    'aplikasi' => 'Cari celah aplikasi lain',
    'cadangan' => 'Cari file backup/database',
    'sqli' => 'Coba suntik database (SQL injection)',
    'xss' => 'Coba suntik skrip (XSS)',
    'lfi' => 'Coba baca berkas server (../)',
    'rce' => 'Coba jalankan perintah di server',
    'unggahan' => 'Coba unggah berkas skrip',
    'pemindai' => 'Alat pemindai otomatis',
    'terlarang' => 'Buka link terlarang',
  ];

  /** Alamat yang tidak punya alasan baik untuk dibuka. */
  private const ALAMAT = [
    'rahasia' => '~(^|/)\.(env|git|svn|hg|aws|ssh|docker|npmrc|htaccess|htpasswd|ds_store|vscode|idea|bash_history)~',
  ];

  /**
   * Serangan hanya bila halamannya tidak ada: aplikasi yang memang punya alamat ini tidak terganggu. Gambar dan dokumen di
   * wp-content/uploads dikecualikan: tautannya masih beredar bila situs ini dulu memakai WordPress. Begitu juga folder com_ dan
   * mod_ milik Joomla: hanya berkas yang dicek pemindai untuk mengenali versinya yang dihitung. Alamat yang diminta
   * berulang oleh dasbor atau aplikasi email biasa (horizon/api, autodiscover.xml) sengaja tidak masuk.
   */
  private const ALAMAT_BILA_TIDAK_ADA = [
    'wordpress' => '~(^|/)(wp-(login|admin|content(?!/uploads/.+\.(jpe?g|png|gif|webp|avif|svg|bmp|ico|heic|mp[34]|webm|pdf|docx?|xlsx?|pptx?|zip|rar)$)|includes|config|json|cron|signup)|xmlrpc\.php|wlwmanifest\.xml)|^/+(wp\d?|wordpress|wp-old)/*$~',
    'rahasia' => '~(^|/)(composer\.(json|lock)$|id_rsa|credentials(\.|$)|server-status|phpmyadmin|pma/|adminer|cgi-bin/|_ignition/|_debugbar/open|telescope/requests|actuator|vendor/(phpunit|ignition|composer)|storage/logs|docker-compose|dockerfile$)|phpinfo|eval-stdin|\.(log|ya?ml)$|^/+config\.js(on)?$~',
    'aplikasi' => '~(^|/)(administrator/(components|manifests|templates|language|index\.php)|changelog\.(txt|md)$|app/kibana|solr/|manager/html|boaform|hnap1|geoserver/web|_fragment$|plugins/\w+/\w+/\w+\.xml$|(components/com_|modules/mod_|media/(com_|mod_|jce/|editors/)).+\.(xml|js|css|ini|txt)$|owa/auth|ecp/current|autodiscover/autodiscover\.json|remote/(login|fgt_lang))|\.(action|axd|ashx|asmx|cfm|do|jsf)$~',
    'cadangan' => '~\.(sql|bak|swp|dump|mdb|sqlite3?)(\.(gz|zip|tar|bz2))?$|(^|/)(backup|back|bak|dump|database|db|www|web|site|website|public_html|htdocs|html|public|admin|sql|data|files|old|new|test)[\w.-]{0,12}\.(zip|rar|7z|tar|tgz|gz|bz2)$|^/+(old(-?site)?|backups?|bak|new(-?site)?|test(ing)?|staging|dev|demo)/*$~',
    'webshell' => '~\.(php\d?|phtml|phar|aspx?|jsp|cgi)(/|$)~',
  ];

  private const ISI = [
    'sqli' => [
      '~\bunion\b[\s(]+(all\b\s*|distinct\b\s*)?[\s(]*select\b~',
      // ' OR '1'='1   |   1 AND 1=1   |   ") or ("a"="a
      '~[\'"`)\d]\s*(or|and|xor|\|\||&&)\s*\(*\s*([\'"]?)\d+\2\s*(=|<|>|like)+\s*[\'"]?\d+~',
      '~[\'"`)]\s*(or|and|xor|\|\||&&)\s*\(*\s*([\'"])[^\'"]{0,30}\2\s*(=|like)\s*[\'"]~',
      '~\bsleep\s*\(\s*[\'"]?\d+[\'"]?\s*\)|\bbenchmark\s*\(\s*\d+\s*,~',
      '~\b(pg_sleep|extractvalue|updatexml|load_file|group_concat|xp_cmdshell|randomblob|utl_inaddr\.\w+|dbms_\w+\.\w+)\s*\(~',
      '~\binformation_schema\b|\bsysobjects\b|\bsqlite_master\b|\bwaitfor\s+delay\b|\binto\s+(out|dump)file\b~',
      '~;\s*(drop|alter|truncate)\s+(table|database)\b|;\s*(select|insert\s+into|delete\s+from|exec)\s+[\w@*(\'"]+.{0,40}(--|;|\(|$)~',
      '~\w[\'"]\)?\s*;?\s*(--[\s-]*|#|/\*.*)$~',
      '~[\'")\d]\s+order\s+by\s+\d+\s*(--|#|$)~',
      '~\(\s*select\s+(\*|@@|\d|count|char|case|sleep|user|version|database|concat)~',
    ],
    'xss' => [
      '~<\s*/?\s*script\b~',
      '~<[a-z!/][^>]{0,200}\bon[a-z]{3,20}\s*=~',
      '~<\s*(iframe|object|embed|svg|math|base|meta|applet)\b~',
      '~\b(javascript|vbscript)\s*:[^\s]{0,80}[(`=]~',
      '~\bdocument\s*\.\s*(cookie|location|write|domain)\b~',
      '~\b(alert|prompt|confirm)\s*[(`]\s*(\d+|document|[\'"][^\'"]{0,40}[\'"])\s*[)`]~',
      '~\bdata:text/html~',
    ],
    'lfi' => [
      '~(\.\.[/\\\\]){2,}~',
      '~/etc/(passwd|shadow|hosts|group)\b|/proc/self/|\b(boot|win)\.ini\b~',
      '~\b(php|expect|phar|glob|zip)://~',
      '~\x00~',
    ],
    'rce' => [
      '~(;|\||&&|`|\$\()\s*(cat|wget|curl|bash|sh|nc|ncat|python\d?|perl|ruby|powershell|cmd\.exe|nslookup|ping)\s+(-|/|http|\$)~',
      '~(;|\||`|\$\()\s*(id|whoami|uname|ifconfig)\s*(;|\||`|\)|-|$)~',
      '~\$\{\s*(jndi|env|sys|lower|upper|::-)~',
      '~<\?(php\b|=)~',
      '~\b(shell_exec|passthru|popen|proc_open|call_user_func(_array)?|base64_decode|file_put_contents|phpinfo)\s*\(~',
      '~\b(eval|system|exec|assert)\s*\(\s*[\'"$]~',
      '~\b(allow_url_include|auto_prepend_file)\s*=|\binvokefunction\b~',
      '~\{\{\s*[\d\'"][^}]{0,60}\*[^}]{0,60}\}\}~',
    ],
  ];

  private const PEMINDAI = '~sqlmap|nikto|nuclei|acunetix|netsparker|nessus|openvas|masscan|zgrab|wpscan|dirbuster|gobuster|feroxbuster|\bffuf|havij|jaeles|w3af|arachni|\bhydra\b|commix|l9explore|xsstrike~i';

  /** Isian yang tidak diperiksa: sandi boleh berisi tanda apa pun, sisanya data milik Livewire dan token. */
  private const LEWATI = '~pass(word|wd)?|sandi|token|captcha|secret|snapshot|checksum|signature|fingerprint~i';

  private const MAKS_PANJANG = 20000;

  public function __construct(private LinkTerlarang $terlarang) {}

  /** Alamat, query, dan User-Agent. */
  public function alamat(Request $request): ?Temuan
  {
    if ($this->dikecualikan($request)) {
      return null;
    }

    $temuan = $this->pola($request);
    $jalur = $this->uraikan(explode('?', (string) $request->getRequestUri(), 2)[0]);
    if ($this->terlarang->kena($jalur)) {
      $temuan ??= $this->bilaTidakAda('terlarang', $jalur);
      $temuan->langsung = true;
    }

    return $temuan;
  }

  private function pola(Request $request): ?Temuan
  {
    if ($this->nyala('pemindai') && preg_match(self::PEMINDAI, (string) $request->userAgent(), $m)) {
      return $this->temuan('pemindai', $m[0]);
    }

    [$mentah, $kueri] = explode('?', (string) $request->getRequestUri(), 2) + [1 => ''];
    $jalur = $this->uraikan($mentah);
    foreach (self::ALAMAT as $kunci => $pola) {
      if ($this->nyala($kunci) && preg_match($pola, $jalur)) {
        return $this->temuan($kunci, $jalur);
      }
    }
    if ($this->nyala('lfi') && preg_match('~(^|/)\.\.([/\\\\]|$)~', $jalur)) {
      return $this->temuan('lfi', $jalur);
    }
    // ?--env=local: PHP yang register_argc_argv-nya menyala membacanya sebagai argumen, dan Laravel lama ikut berganti lingkungan.
    if ($this->nyala('rce') && str_starts_with($this->uraikan($kueri), '--env')) {
      return $this->temuan('rce', explode('&', $kueri)[0]);
    }
    if ($temuan = $this->teks($mentah) ?? $this->kumpulan($request->query->all())) {
      return $temuan;
    }

    foreach (self::ALAMAT_BILA_TIDAK_ADA as $kunci => $pola) {
      if ($this->nyala($kunci) && preg_match($pola, $jalur) && ! preg_match('~^/index\.php(/|$)~', $jalur)) {
        return $this->bilaTidakAda($kunci, $jalur);
      }
    }

    return $this->nyala('cadangan') && $this->arsipSitus($request, $jalur) ? $this->bilaTidakAda('cadangan', $jalur) : null;
  }

  /** Arsip di folder utama yang namanya menebak isi server atau nama situs ini sendiri: /contoh.go.id.zip, /contoh.tar.gz, /cgi-bin.rar. */
  private function arsipSitus(Request $request, string $jalur): bool
  {
    if (! preg_match('~^/+(\.?[\w-][\w.-]*?)(\.tar)?\.(zip|rar|7z|tar|tgz|gz|bz2)$~', $jalur, $m)) {
      return false;
    }
    $situs = preg_replace('~^www\.~', '', strtolower($request->getHost()));

    return in_array($m[1], ['.well-known', 'well-known', 'cgi-bin', 'app', 'application', 'laravel', $situs, strtok($situs, '.')], true);
  }

  private function bilaTidakAda(string $kunci, string $jalur): Temuan
  {
    return new Temuan($kunci, self::LABEL[$kunci], mb_strimwidth($jalur, 0, 160, '…'), bilaTidakAda: true);
  }

  /** Isi form, JSON, kiriman Livewire, dan nama berkas yang diunggah. */
  public function kiriman(Request $request): ?Temuan
  {
    if ($request->is(...(array) config('threatwatch.kecualikan'))) {
      return null;
    }

    if ($this->nyala('unggahan')) {
      $temuan = null;
      $berkas = $request->allFiles();
      array_walk_recursive($berkas, function ($b) use (&$temuan) {
        if ($b instanceof UploadedFile && preg_match('~\.(php\d?|phtml|phar|aspx?|jsp|cgi|htaccess)(\.|$)~i', $b->getClientOriginalName())) {
          $temuan ??= $this->temuan('unggahan', $b->getClientOriginalName());
        }
      });
      if ($temuan) {
        return $temuan;
      }
    }

    return $this->kumpulan($request->isJson() ? $request->json()->all() : $request->request->all());
  }

  /** Satu teks, mis. isi sebuah isian. */
  public function teks(string $teks): ?Temuan
  {
    $teks = $this->uraikan($teks);
    foreach (self::ISI as $kunci => $daftar) {
      if (! $this->nyala($kunci)) {
        continue;
      }
      foreach ($daftar as $pola) {
        if (preg_match($pola, $teks, $m, PREG_OFFSET_CAPTURE)) {
          return $this->temuan($kunci, substr($teks, max(0, $m[0][1] - 40), 160));
        }
      }
    }

    return null;
  }

  private function kumpulan(array $data, int $dalam = 0): ?Temuan
  {
    if ($dalam > 8) {
      return null;
    }

    foreach (array_slice($data, 0, 300, true) as $nama => $nilai) {
      if (is_string($nama) && preg_match(self::LEWATI, $nama)) {
        continue;
      }
      $temuan = match (true) {
        is_array($nilai) => $this->kumpulan($nilai, $dalam + 1),
        is_string($nilai) && $nilai !== '' => $this->teks($nilai),
        default => null,
      };
      if ($temuan ??= is_string($nama) && strlen($nama) > 8 ? $this->teks($nama) : null) {
        return $temuan;
      }
    }

    return null;
  }

  /** Bentuk yang diperiksa: huruf kecil, tanpa penyamaran (%27, %2527, &#39;, komentar di sela perintah SQL). */
  private function uraikan(string $teks): string
  {
    $teks = substr($teks, 0, self::MAKS_PANJANG);
    for ($i = 0; $i < 2 && str_contains($teks, '%'); $i++) {
      $teks = rawurldecode($teks);
    }
    $teks = html_entity_decode($teks, ENT_QUOTES | ENT_HTML5);
    $teks = preg_replace('~/\*.{0,200}?\*/~s', ' ', $teks) ?? $teks;

    return strtolower(preg_replace('~[ \t\r\n\v\f]+~', ' ', $teks) ?? $teks);
  }

  private function temuan(string $kunci, string $cuplikan): Temuan
  {
    return new Temuan($kunci, self::LABEL[$kunci], mb_strimwidth(mb_scrub(trim($cuplikan)), 0, 160, '…'));
  }

  private function nyala(string $kunci): bool
  {
    return ! in_array($kunci, (array) config('threatwatch.matikan_aturan'), true);
  }

  /** Dasbor sendiri ikut dikecualikan: admin perlu bisa mencari pola serangan di Log Keamanan. */
  private function dikecualikan(Request $request): bool
  {
    return Threatwatch::dasbor($request) || $request->is(...(array) config('threatwatch.kecualikan'));
  }
}
