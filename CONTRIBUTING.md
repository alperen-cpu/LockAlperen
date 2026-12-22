# Katkı rehberi

LockAlperen bir parola yöneticisi: bir hata, birinin bütün parolalarını kaybetmesi ya da
sızdırması demek olabilir. Bu yüzden kurallar biraz katı.

## Başlamadan

- **Güvenlik açığı** bulduysanız issue açmayın; [SECURITY.md](SECURITY.md)'deki yoldan özel
  olarak bildirin.
- Büyük bir değişiklik için önce bir issue açıp yaklaşımı konuşalım.
- Geliştirme ortamı ve Linux'ta gereken paketler: [apps/desktop/README.md](apps/desktop/README.md).

## Bir değişiklik göndermeden önce

```sh
cargo fmt --all && cargo clippy --all-targets && cargo test      # çekirdek
cd apps/desktop/src-tauri
cargo fmt && cargo clippy --all-targets && cargo test             # masaüstü (Rust)
cd .. && npx tsc --noEmit                                         # arayüz
```

Windows'a özel kod (`#[cfg(windows)]`) Linux'ta derlenmez; CI'daki Windows işi ya da bir Windows
makinesi gerekir.

## Kurallar

**Kasa formatı ve veri**
- Kasa formatında (`crates/lav-core/src/format.rs`, `model.rs`) yapılan her değişiklik eski
  kasaları açabilmeye devam etmeli. Yeni alanlar `#[serde(default)]` ile eklenir.
- `crates/lav-core/tests/fixtures/compat/` altındaki kasalar **hiçbir zaman yeniden üretilmez**.
  Test kırılırsa düzeltilecek olan koddur. Modele yeni bir alan eklendiyse o sürümün etiketiyle
  yeni bir uyumluluk kasası eklenir (oradaki README'ye bakın).
- Kasa yalnızca `Vault::save_file` ile yazılır (geçici dosya, fsync, `.bak`, atomik yeniden
  adlandırma, çakışma denetimi). Kasa dosyasına başka bir yoldan yazmayın.

**Sırlar**
- Parola, not, TOTP gizli anahtarı ve korumalı alanlar WebView'e yalnızca kullanıcı açıkça
  istediğinde gider (göster, düzenle). Liste ve özet tipleri sır taşımaz.
- Sır tutan bellek `Zeroizing` / `SecretString` ile silinir; `Debug` çıktısında sır ve hesap
  bilgisi (başlık, kullanıcı adı, adres) yazmaz.
- Güvenilmeyen girdiler (içe aktarılan dosyalar, site ikonları, tarayıcı eklentisinden gelen
  mesajlar) için boyut, sayı ve derinlik sınırı konur ve kötü niyetli girdi testi yazılır.

**Bağımlılıklar**
- Yeni bir crate ya da npm paketi eklemeden önce gerçekten gerekli mi düşünün; her paket tedarik
  zinciri riski. Sürümler tam sabitlenir (`=x.y.z`) ve CI'daki `cargo audit` / `cargo deny`
  geçmelidir.
- `apps/desktop/src-tauri/vendor/keepass` yamalı bir kopyadır; değişiklikler
  `vendor/keepass/LOCKALPEREN.md`'ye yazılır.

**Arayüz metni**
- Arayüz Türkçedir; kısa ve açık yazılır. Terimler: "kasa", "kayıt", "klasör", "ana parola".
- Bildirim alanındaki simge için "sistem simgesi" ya da Ubuntu'da "üst çubuktaki simge" denir.
- Hata mesajı kullanıcının ne yapacağını söyler; iç ayrıntı (yol, hata kodu) göstermez.

**Commit ve PR**
- Commit mesajı İngilizce, ilk satırı `alan: ne değişti` biçiminde (`core:`, `desktop:`,
  `import:`, `docs:`, `release:`).
- Kullanıcıya görünen her değişiklik `CHANGELOG.md`'nin `[Yayınlanmadı]` bölümüne Türkçe yazılır.
- Güvenlikle ilgili bir değişiklik `SECURITY.md`'yi ya da `docs/THREAT_MODEL.md`'yi de günceller.

## Lisans

Gönderdiğiniz katkılar projenin lisansı olan MIT ile lisanslanır.
