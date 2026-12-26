<?php

namespace Threatwatch\Tests;

use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Support\Facades\Http;
use Threatwatch\DaftarBlokir;
use Threatwatch\Models\Blokir;
use Threatwatch\Models\Kunjungan;
use Threatwatch\Pengaturan;

class DasborTest extends TestCase
{
  protected function setUp(): void
  {
    parent::setUp();
    $this->withoutMiddleware([ValidateCsrfToken::class]);
  }

  public function test_hanya_untuk_akun_threatwatch(): void
  {
    foreach ([null, $this->akun()] as $pengguna) {
      $pengguna && $this->actingAs($pengguna);
      $this->get('/threatwatch')->assertRedirect('/threatwatch/masuk');
      $this->getJson('/threatwatch/lalu-lintas?sejak=0')->assertUnauthorized();
      $this->post('/threatwatch/blokir', ['ip' => '36.85.1.3', 'lama' => 0, 'alasan' => 'x'])->assertRedirect('/threatwatch/masuk');
    }
    $this->assertSame(0, Blokir::count());
  }

  public function test_semua_halaman_terbuka(): void
  {
    $this->get("/cari?q=1'+OR+'1'='1", ['User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64) Chrome/143.0 Safari/537.36']);
    $this->get('/cari?q=<b>x</b><script>alert(1)</script>');
    app(DaftarBlokir::class)->blokir('36.85.9.9', 90000, 'Cari webshell (cache.php, dll)');
    app(DaftarBlokir::class)->blokir('2404:c0:1:2::1', null, 'x', 'manual', 'Budi');
    app(DaftarBlokir::class)->blokir('36.85.9.10', 60, 'x');
    app(DaftarBlokir::class)->lepas('36.85.9.10', 'Budi');
    app(DaftarBlokir::class)->usulkan('36.85.9.11', 'Banyak 404, pemindai otomatis');

    $this->sebagaiAdmin();
    $this->get('/threatwatch')->assertOk()->assertSee('Serangan hari ini')->assertSee('Mode pantau')->assertSee(self::TAMU)->assertHeader('Cache-Control', 'no-store, private');
    $this->get('/threatwatch/lalu-lintas')->assertOk()->assertSee('Chrome 143 · Windows')->assertSee('SQL injection')->assertDontSee('<script>alert(1)', false);
    $this->get('/threatwatch/blokir')->assertOk()->assertSee('2404:c0:1:2::/64')->assertSee('Permanen')->assertSee('1 hari 1 jam lagi')->assertSee('36.85.9.11')->assertSee('Dilepas (Budi)');
    $this->get('/threatwatch/pengaturan')->assertOk()->assertSee('Nama terlarang');
    $this->assertSame(0, Kunjungan::whereNull('jenis')->where('alamat', 'like', '/threatwatch%')->count(), 'dasbor tidak mencatat dirinya sendiri');
  }

  public function test_lalu_lintas_disaring_dan_menyegar(): void
  {
    $this->get('/cari?q=ktp');
    $this->get('/tidak-ada');
    $this->sebagaiAdmin();
    $this->get('/threatwatch/lalu-lintas?jenis=tidak_ada')->assertSee('/tidak-ada')->assertDontSee('q=ktp');
    $this->get('/threatwatch/lalu-lintas?cari=ktp')->assertSee('q=ktp')->assertDontSee('/tidak-ada');

    $sejak = Kunjungan::min('id');
    $json = $this->getJson("/threatwatch/lalu-lintas?sejak=$sejak")->assertOk()->json();
    $this->assertSame(Kunjungan::max('id'), $json['terakhir']);
    $this->assertStringContainsString('/tidak-ada', $json['html']);
    $this->assertStringNotContainsString('q=ktp', $json['html']);
  }

  public function test_admin_boleh_mencari_pola_serangan_dan_tidak_ditawari_memblokir_dirinya(): void
  {
    $this->lindungi(['serangan' => 1]);
    $this->sebagaiAdmin();
    $this->get('/cari');
    $this->get('/threatwatch/lalu-lintas?cari=' . urlencode("' OR '1'='1"))->assertOk();
    $this->get('/threatwatch/lalu-lintas')->assertOk()->assertSee('>Anda<', false)->assertDontSee('data-blokir="' . self::TAMU . '"', false);
    $this->assertSame(0, Blokir::count());
  }

  public function test_blokir_permanen_dan_lepas_dari_dasbor(): void
  {
    $this->sebagaiAdmin();
    $this->post('/threatwatch/blokir', ['ip' => '36.85.1.3', 'lama' => 3600, 'alasan' => 'Tebak password login'])->assertSessionHasNoErrors();
    $b = Blokir::sole();
    $this->assertSame(['manual', 'threatwatch'], [$b->sumber, $b->oleh]);

    $this->post("/threatwatch/blokir/{$b->id}/permanen")->assertSessionHasNoErrors();
    $b = Blokir::aktif()->sole();
    $this->assertNull($b->sampai);

    $this->post("/threatwatch/blokir/{$b->id}/lepas");
    $this->assertSame(0, Blokir::aktif()->count());
    $this->assertFileDoesNotExist($this->berkasBlokir('36.85.1.3'));

    $this->post('/threatwatch/blokir', ['ip' => self::TAMU, 'lama' => 0, 'alasan' => 'x'])->assertSessionHasErrors('ip');
    $this->post('/threatwatch/blokir', ['ip' => '127.0.0.1', 'lama' => 0, 'alasan' => 'x'])->assertSessionHasErrors('ip');
  }

  public function test_pengaturan_disimpan_dan_langsung_berlaku(): void
  {
    app(DaftarBlokir::class)->blokir('36.85.9.9', null, 'x');
    $this->sebagaiAdmin();
    $isi = ['mode' => 'lindungi', 'serangan' => 5, 'lama_blokir' => 86400, 'banyak_404' => 50, 'permintaan_per_menit' => 300,
      'gagal_login' => 6, 'lama_blokir_login' => 3600, 'nama_terlarang' => "admin\r\nroot", 'daftar_putih' => '36.85.9.0/24'];
    $this->post('/threatwatch/pengaturan', $isi)->assertSessionHasNoErrors();

    $aturan = $this->app->make(Pengaturan::class);
    $this->assertTrue($aturan->melindungi());
    $this->assertSame([5, ['admin', 'root'], ['36.85.9.0/24']], [$aturan->ambil('serangan'), $aturan->ambil('nama_terlarang'), $aturan->ambil('daftar_putih')]);
    $this->assertSame(0, Blokir::aktif()->count(), 'IP di daftar putih dibebaskan');

    foreach (['bukan-ip', '1.2.3.4/99', '0.0.0.0/0'] as $salah) {
      $this->post('/threatwatch/pengaturan', ['daftar_putih' => $salah] + $isi)->assertSessionHasErrors('daftar_putih');
    }
  }

  public function test_pemilik_ip(): void
  {
    Http::fake(['rdap.org/*' => Http::response(['name' => 'TELKOMNET', 'country' => 'ID', 'entities' => [['roles' => ['registrant'], 'vcardArray' => ['vcard', [['fn', [], 'text', 'PT Telkom Indonesia']]]]]])]);
    $this->sebagaiAdmin();
    $this->getJson('/threatwatch/pemilik-ip?ip=36.85.1.3')->assertExactJson(['pemilik' => 'PT Telkom Indonesia · TELKOMNET · ID']);
    $this->getJson('/threatwatch/pemilik-ip?ip=192.168.1.1')->assertExactJson(['pemilik' => 'IP lokal']);
    Http::assertSentCount(1);
  }
}
