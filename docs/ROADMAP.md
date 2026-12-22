# 1.0 yolu

LockAlperen'in "genç proje" uyarısını kaldırıp 1.0 diyebilmesi için gerekenler. Ölçüt, kodun ne
kadar iyi göründüğü değil; kasaların yıllarca güvenle açılacağına dair **kanıt**.

## 1.0 ölçütleri

| Ölçüt | Durum |
|---|---|
| Kasa formatı dondurulmuş: 1.x içinde her sürümün yazdığı kasa her sonraki sürümde açılır | ✅ Format v2 / şema 1, 0.2.0'dan beri değişmedi. Uyumluluk kasaları (0.2.0, 0.12.0) her CI'da açılıyor (`crates/lav-core/tests/compat_fixtures.rs`) |
| Çökmeye dayanıklı kaydetme ve yedek | ✅ Geçici dosya + fsync + `.bak` + atomik yeniden adlandırma; çakışma ve kilit denetimi; çökme anları testli (`vault_save_tests.rs`) |
| Başka yöneticilerden geçiş | ✅ KeePass (KDBX 4 ve 3.1), CSV (Chrome, Firefox, Bitwarden, KeePassXC, 1Password) |
| Doğrulanabilir sürümler | ✅ İmzalı güncelleme, `SHA256SUMS`, GitHub derleme kaynağı kaydı |
| Gerçek cihazda test (Windows 10/11, Ubuntu 22.04/24.04) | ✅ Her sürümden önce elle |
| Windows kod imzası (SmartScreen uyarısı olmadan kurulum) | ⏳ Sertifika gerekiyor: SignPath Foundation (açık kaynağa ücretsiz), Certum Open Source ya da Azure Trusted Signing |
| Bağımsız güvenlik incelemesi (en azından kriptografi ve kasa formatı) | ⏳ Yapılmadı. Seçenekler: OSTIF / NLnet gibi açık kaynak fonları, ya da yalnızca `crates/lav-core` için ücretli bir inceleme |
| Gerçek kullanıcılarla zaman: 6 ay boyunca hiçbir sürümde veri kaybı bildirilmemesi | ⏳ Saat, ilk dış kullanıcıyla başlar |
| Özel güvenlik bildirimi kanalı | ⏳ GitHub'da "Private vulnerability reporting" açılmalı |

## 1.0'dan sonra sürüm kuralları

- Sürüm numarası semver'e uyar: 1.x içinde kasa formatı ve ayar dosyaları bozulmaz.
- Kasa formatını kıran bir değişiklik ancak 2.0'da olur ve eski formatı okumaya devam eder.
- Yeni bir sürüm önce birkaç gün yalnızca indirme olarak yayınlanır; uygulama içi güncelleme,
  sorun bildirilmezse açılır (taslak sürüm → yayın).

## Bilinçli olarak yapılmayanlar

Mobil uygulama, senkron sunucusu, Windows Hello ve hesap sistemi. Nedenleri: saldırı yüzeyi ve
"her şey sizde" ilkesi ([THREAT_MODEL.md](THREAT_MODEL.md)).

## Sonra bakılacaklar

- Sızıntı denetimi (Have I Been Pwned, k-anonimlik). Ağa yeni bir bağlantı açtığı için
  varsayılan olarak kapalı olmalı ve ne gönderildiği açıkça söylenmeli.
- Linux'ta otomatik yazma (Wayland izin vermiyor; X11 ve portal seçenekleri araştırılacak).
- Firefox eklentisi.
