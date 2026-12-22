# Uyumluluk kasaları

Bu klasördeki `.lav` dosyaları, adlarındaki sürümün **kendi kodu** ile üretildi: o sürümün
etiketinden derlenen `lav-core`, `make_fixture.rs.txt` programını çalıştırdı. Test
(`tests/compat_fixtures.rs`) bunların bugünkü kodla açıldığını ve her alanın aynen okunduğunu
denetler. Böylece eski bir sürümün kaydettiği kasanın yenisinde açılmaması ya da bir alanın
kaybolması CI'da yakalanır.

| Dosya | Üreten sürüm | Parola | Anahtar dosyası |
|---|---|---|---|
| `v0.2.0-password.lav` | 0.2.0 (ilk sürüm) | `uyumluluk-parolası-ğüş` | yok |
| `v0.2.0-keyfile.lav` | 0.2.0 | `anahtar-parolası` | test içindeki 64 bayt |
| `v0.12.0-password.lav` | 0.12.0 (o sürümdeki bütün alanlar dolu) | `uyumluluk-parolası-ğüş` | yok |
| `v0.12.0-keyfile.lav` | 0.12.0 | `anahtar-parolası` | test içindeki 64 bayt |

Kurallar:
- **Bu dosyalar hiçbir zaman yeniden üretilmez ya da değiştirilmez.** Test kırılırsa düzeltilecek
  olan koddur, dosya değil.
- Kasa modeline yeni bir alan eklendiğinde, o alanı dolduran bir kasa o sürümün etiketinden
  üretilip buraya **eklenir** ve teste bir blok yazılır.
- 0.2.0 programı yalnızca o sürümde olan alanları doldurur (`FULL = false`); yeni alanlar
  (`full_entry`, `full_vault`) 0.12.0 ile gelir.

Üretme (örnek, 0.12.0):

```sh
git worktree add --detach /tmp/lav-0.12.0 v0.12.0
mkdir -p /tmp/lav-0.12.0/crates/lav-core/examples
cp make_fixture.rs.txt /tmp/lav-0.12.0/crates/lav-core/examples/make_fixture.rs
cd /tmp/lav-0.12.0 && cargo run --locked -p lav-core --example make_fixture -- <çıktı-klasörü> v0.12.0
```

Parolalar ve içerik tamamen örnektir; bu kasalarda gerçek bir sır yoktur.
