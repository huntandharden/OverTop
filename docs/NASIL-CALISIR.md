# OverTop nasıl çalışır

[English](HOW-IT-WORKS.md) · **Türkçe**

## İki program

- `overtop` masaüstü uygulamasıdır. `127.0.0.1` üzerinde küçük bir web sunucusu başlatır ve arayüzü yerel bir pencerede gösterir (Windows'ta Edge WebView2, macOS'ta WKWebView). Linux'ta varsayılan tarayıcınızı açar.
- `otop` komut satırı aracıdır. Aynı iç paketleri kullanır.

İkisi de cgo'suz Go ile derlenir (macOS pencere köprüsü tek istisnadır). Kurulum yoktur, sürücü yüklenmez. Ayarlar, geçmiş ve deliller programın yanındaki `data` klasöründe durur. Klasörü `portable.toml` dosyası işaretler.

## Katmanlar

```
Arayüz     web arayüzü (gömülü HTML/JS/CSS)   CLI (otop)   MCP sunucusu
Uygulama   REST + canlı akış (SSE)  motor döngüsü  governor  procmon  YZ  araç seti
Çekirdek   örnekleyici, anlık görüntüler, depolama (SQLite, saf Go)
HAL        tek arayüz: hal.Provider
Platform   windows | darwin | linux
```

İşletim sistemiyle yalnız platform katmanı konuşur. Üstündeki her şey üç sistemde ortaktır. Bir sistem bir işi yapamıyorsa (örneğin Linux'ta süreç denetimi) sağlayıcı hata döner ve arayüz bunu söyler.

## Veri akışı

1. Motor saniyede bir (pencere gizliyken daha seyrek) sağlayıcıdan sistem ve süreç değerlerini ister.
2. Örnekleyici bir anlık görüntü oluşturur ve yakın geçmişi halka tamponda tutar. Görüntüler yerel SQLite veritabanına da yazılır.
3. Governor kurallarını her görüntüye uygular. Varsayılan dry-run modunda yalnızca ne yapacağını kaydeder. Enforce modunda uygular ve her eylem denetim kaydına yazılır.
4. Arayüz SSE ile küçük bir canlı akış alır. Yalnız açık ekranın ihtiyacı olan veri gönderilir.
5. Procmon benzeri olaylar bir yoklama izleyicisinden gelir. Yetki varsa yerel akıştan gelir: Windows'ta ETW, Linux'ta proc connector veya eBPF. macOS Endpoint Security desteklenmez.

## Tespit ve adli analiz

- **Kurallar.** Yerleşik kurallar süreç davranışına bakar (örneğin bir Office uygulamasının betik ortamı başlatması) ve MITRE ATT&CK teknik numarası ile açıklama taşır. Ek kurallar Sigma biçiminde `data/rules/*.yml` içine konur. Desteklenen Sigma kategorileri süreç oluşturma, ağ bağlantısı, DNS sorgusu, dosya olayı, kayıt defteri ve görüntü yüklemedir.
- **Snapshot** süreçleri, servisleri, başlangıç öğelerini, görevleri ve portları kaydeder, iki an karşılaştırılabilir.
- **Kanıt paketi** sistem bilgilerini bir klasöre SHA-256 listesiyle kopyalar. Doğrulama değişen dosyayı bulur.
- **Desen taraması** YARA'nın bir alt kümesini destekler (metin ve hex dizgileri, regex, koşullar).
- **Bellek dökümü.** OverTop işletim sisteminden döküm yazmasını ister. Sistem reddederse tam Windows hatasını ve olası nedenleri (yetki, korumalı süreç, RunAsPPL, saldırı yüzeyi azaltma kuralları) yazar. Bu korumaları aşmaya çalışmaz.
- **Denetim kaydı.** Governor eylemleri ve dökümler SHA-256 ile zincirlenir, kaydın ortasında yapılan değişiklik fark edilir.

## Güvenlik modeli

- Sunucu yalnız döngü adresini dinler. Başlatma adresindeki tek kullanımlık bilet HttpOnly, SameSite=Strict çereze çevrilir. İstekler döngü adresi Host başlığı taşımalıdır, durum değiştiren uç noktalar yalnız POST ve CSRF başlığı kabul eder.
- Arayüzde satır içi betik ve stil yoktur, Content Security Policy `script-src 'self'; style-src 'self'` biçimindedir. Düğmeler kısa bir izinli işlev listesini çağırır.
- Yıkıcı eylemler onay ister. `--read-only` hepsini başlangıçta engeller.
- Yapay zekâ sağlayıcılarına giden veri önce maskelenir (yollar, kullanıcı adları, anahtarlar). Varsayılan sağlayıcı yereldir (Ollama). Uzak sağlayıcılar kendi API anahtarınızı ister.
- İsteğe bağlı Windows servisi korumalı bir klasöre kopyalanır, yerel kanalı değişiklik yapan komutlarda yalnız yöneticiyi kabul eder.

## Boştaki maliyet

Hedef boşta bir CPU çekirdeğinin %1'inin ve 150 MB belleğin altıdır. OverTop süreci kendi başına CPU hedefini tutar. Windows'taki pencere WebView2 kullanır, bu da birkaç süreç ve büyük bir sabit bellek ekler, bu yüzden bütün ağaç bellek hedefini tutmaz. `tools/idlebench` ağacı ölçer.

## Bilmeniz gereken sınırlar

- Windows ve macOS kodu Linux'tan çapraz derlenir. Yalnız Windows'a özgü bazı özellikler (ETW yığınları ve semboller, önyükleme günlüğü, kalıcılık taraması, süreç başına GPU) az sayıda makinede doğrulandı.
- Paketler kod imzalı veya noter onaylı değildir.
- Tespit sezgiseldir. Bir bulgu ipucudur, kanıt değildir.
- Linux'ta izleme var, süreç denetimi yok.
