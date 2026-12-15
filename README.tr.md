# OverTop (`otop`) — Unified Task Manager, Procmon, Process Explorer, Process Hacker & Resource Governor

**Türkçe** · [English](README.md)


**OverTop**, Windows (10/11) ve macOS (Apple Silicon & Intel) için geliştirilmiş; **Sysinternals Process Explorer**, **Sysinternals Process Monitor (Procmon)** ve **Process Hacker (System Informer)** yeteneklerini **%100 portable (kurulumsuz, sıfır harici DLL/sürücü)** tek bir çatı altında birleştiren gelişmiş sistem yönetim ve adli analiz aracıdır.

---

## macOS ve Linux test paketleri

- **Mac** için Apple Silicon ve Intel kodunu birlikte içeren ZIP’i yazılabilir bir klasöre açın. `OverTop.app`, `otop` ve `portable.toml` yan yana kalsın. Test paketi Developer ID ile imzalanmış veya noter onaylı değildir. macOS çalıştırmayı engellerse aşağıdaki yerel kaynak derlemesini kullanın.
- **Linux** için `uname -m` çıktısı `x86_64` ise `amd64`, `aarch64` ise `arm64` arşivini seçin. `tar -xzf DOSYA.tar.gz` ile açın. Çıkan klasörde `./overtop` komutu yerel oturumu varsayılan tarayıcıda açar. Masaüstü ve `xdg-open` gerekir. Oturumu bitirmek için terminalde Ctrl+C kullanın. Tarayıcı sekmesini kapatmak tek başına sunucuyu durdurmaz.
- **Linux izleme kapsamı** CPU, RAM, disk, ağ, süreçler, iş parçacıkları, zaman çizelgesi, olay kaydı ve mevcutsa sıcaklık sensörleridir. Derin İnceleme’de Genel ve İş parçacıkları kullanılır. İşlem denetimi, otomatik müdahale, diğer inceleme sekmeleri, servis yönetimi ve bazı sisteme özel araçlar bu platformda desteklenmez. Kapsayıcı ve WSL sayaçları ana sistemden farklı olabilir.
- Her iki platformda `./otop version` ve `./otop help` ile başlayın. Paket dizininde kaynak derlemesi gerekmez. Test ve yeniden derleme adımları için [platform kontrol kılavuzunu](packaging/portable/TEST-TR.md) açın.

## Yardım ve Hakkında

Üst çubuktan **Yardım** seçin veya **F1** tuşuna basın. Açık ekranın ya da inceleme sekmesinin rehberi görünür. Menü adı, kısayol veya sorunla arayın. **Esc** ile işleminize dönün. Yardım içeriği uygulamaya gömülüdür ve internet gerektirmez. **••• → Hakkında** bölümünde sürüm, çalışma modu ve platform bilgisi yer alır.

## Olay inceleme ve süreli profil denemesi

- Uygulama penceresi odaktayken **Ctrl+Shift+S** ile bir anı işaretleyin. Olaylar görünümünde önceki 60 saniye ile sonraki 15 saniyeyi inceleyin. Normal çıkışta henüz tamamlanmamış kayıt eldeki örneklerle saklanır. En fazla 12 işaretli kayıt yerel SQLite geçmişine yazılır ve geçmiş saklama ayarıyla temizlenir.
- Her kayıtta örnek başına en fazla 1024 sürecin adı, uygulama grubu, PID ve başlangıç kimliği, ön plan ve koruma bilgileri ile CPU, çalışma kümesi ve G/Ç sayaçları tutulur. Kapalı geçen süre, eksik veya atlanan örnekler ve kısa süreçler için tam kapsama garantisi yoktur. G/Ç miktarı disk gecikmesini ölçmez.
- **Destek raporu** seçeneği anonim sıraları, göreli süreyi ve sayaçları gösterir. HTML veya JSON önizlemesini inceleyip yerel olarak indirin. Paylaşım otomatik yapılmaz.
- **Profiller** altında toplantı, oyun, geliştirme, yerel yapay zekâ, video ve pil hazır ayarları süreç CPU eşiğini ve eşiğin aşılma süresini belirler. Sınama, aynı isimli süreçleri PID ve başlangıç zamanına göre ayrı değerlendirir. Güncel koruma listeleri kullanılır. Geçmişin tekrar oynatılması gerçek kazanç ölçmez.
- **Yalnızca izle** sisteme müdahale etmez. Windows’ta **Önceliği düşür** seçildiğinde onayla tek bir normal öncelikli arka plan süreci için 1–60 dakikalık deneme başlar. Öncelik eşik altına inildiğinde, ön plana geçildiğinde, durdurmada, süre sonunda ve normal çıkışta geri alınır. Doğrulanamayan geri yükleme beklemede gösterilir. Zorla kapatmada geri alma garanti edilemez. Kalıcı kuralların etkin uygulama moduyla birlikte kullanılamaz.
- **İş yükleri** açıldığında ana sistem, çalışan WSL dağıtımları, Docker Compose ve bilinen yerel yapay zekâ süreçleri ayrı gösterilir. Süreç adına dayalı sınıflandırma tahminidir. Sanal makine sayacı dağıtımlara bölünmez, GPU kapasitesi modele atfedilmez.
- **Ctrl+K** ile tam süreç dizininde arayın. **Araçlar** altında gelişmiş ekranlar, **Kurallar** altında kalıcı yönetim ayarları, üst menüde dil ve tema bulunur.

## Temel Yetenekler

### 1. Modern Masaüstü Arayüzü (`overtop.exe` / `OverTop.app`)
* **%100 Portable Tek Çalıştırılabilir Dosya (~13 MiB, `CGO_ENABLED=0` Windows derlemesi):** İşletim sistemine yerleşik motorları (Windows 10/11 `Edge WebView2` karanlık başlık çubuklu yerel Win32 penceresi ve macOS `Cocoa/WKWebView`) kullanır; önbellek ve veritabanı dahi çalıştığı klasördeki `./data/` içinde izole tutulur.
* **Daraltılabilir yan menü ve gelişmiş araçlar:**
  * **Genel Bakış (Overview):** İşlemci, bellek, disk ve ağ kartları, çift serili zaman çizelgesi ve en yoğun uygulama grupları.
  * **Süreçler — Process Explorer & System Informer:** Düz Liste, Süreç Ağacı ve Uygulama Grupları; yeni başlayan süreçler için yeşil, sonlananlar için kırmızı, EcoQoS ve ön plan için özel satır renklendirmesi; sağ tık bağlam menüsü.
  * **Derin İnceleme** sol menüden açılır. Ad veya PID ile süreç seçin. Süreçler ekranında çift tıklama, sağ tık ve Derin incele düğmesi de aynı çalışma alanına gider. Üst menüdeki 10 bölüm arasında ok tuşlarıyla gezilebilir. İş parçacıkları ve varsa bekleme zincirleri arama ve sayfalama ile ayrı ayrı incelenir. Tabloda uzun bir değerin tamamını görmek için çift tıklayın. Geri düğmesi veya Esc önceki ekrana döner. Yenile ile yeni bir anlık görüntü alın.
    1. **Genel & İmza:** PEB Komut Satırı, Çalışma Dizini (CWD), Mimari, **SHA-256**, çevrimdışı **`WinVerifyTrust` Authenticode / `codesign` Dijital İmza Doğrulama**, Bütünlük Seviyesi (`System`/`High`/`Medium`/`Low`), Exploit Korumaları (`DEP`, `HighEntropy-ASLR`, `CFG`, `DynamicCodeBlocked`) ve özel `RWX` bellek sayacı.
    2. **Threads & Wait Chains:** Modül+Offset sembolize başlangıç adresleri (`ntdll.dll+0x...`), deadlock/wait-chain analizi ve **tekil Thread Askıya Alma / Devam Ettirme (`SuspendThread`/`ResumeThread`)**.
    3. **Modüller (DLL / dylib):** Taban adresleri, boyutlar ve tam dosya yolları.
    4. **Handles / Dosyalar:** Çözümlenmiş çekirdek nesneleri ve **Zorla Handle Kapatma (`DUPLICATE_CLOSE_SOURCE`)** ile kilitli dosyaları kurtarma.
    5. **Bellek Haritası (`RWX` Vurgulu):** Sanal bellek bölgeleri, özel `RWX` enjeksiyon vurgusu ve tek tıkla Hex geçişi.
    6. **Canlı Bellek Dizgileri (Memory Strings):** Çalışan sürecin belleğinden ASCII ve UTF-16LE dizgi tarama/filtreleme.
    7. **Hex Okuyucu:** Herhangi bir sanal bellek adresinden canlı Hex + ASCII dökümü.
    8. **Ortam Değişkenleri (PEB Environment):** Gizli anahtar maskelemeli canlı süreç ortam değişkenleri.
    9. **Token & Yetkiler:** Süreç yetkilerini (`SeDebugPrivilege` vb.) canlı etkinleştirme/devre dışı bırakma.
    10. **Ağ & AI Analiz:** Sürece ait aktif soketler ve veri-maskelemeli AI açıklaması.
  * **Procmon Canlı Etkinlik İzleyici:** Sürücü kurmadan **Process**, **FileSystem** (`ReadDirectoryChangesW`), **Registry / Plist** ve **Network** canlı olay akışı, **Include / Exclude Kural Oluşturucu**, **Süreç Etkinlik Özeti** ve JSON dışa aktarma.
  * **Global Handle / Kilitli Dosya / DLL Arama (`Ctrl+F`)** ve **Hızlı Komut Paleti (`Ctrl+K`)**.
  * **Performans & Tıklanabilir Spike Analizi**, **Risk & Bellek Tarayıcı** (Masquerading, Temp çalıştırma, özel `RWX` tespiti ve onaylı **Sonlandır ve engelle**), **Sistem Araç Seti** (RAM Temizleyici, Güvenli Disk Önbellek Temizleyici, DNS Flush, TCP Ping, AI Sistem Danışmanı), **Docker & Compose (Sıfır-CLI + 200 Satır Log)**, **Servisler**, **Başlangıç & Zamanlanmış Görevler**, **Kullanıcı Oturumları** ve **5 Dil (TR/EN/DE/FR/ES) + Karanlık/Aydınlık Tema**.

---

## Sürüm ve taşınabilir paket

Sürüm kaynağı [internal/version/VERSION](internal/version/VERSION) dosyasıdır. CLI, masaüstü, MCP, macOS uygulama bilgileri ve dağıtım adı aynı değeri kullanır. Yerel sürümü `otop version` ile kontrol edin.

* Windows amd64 paketini hazırlamak için Windows 10/11 SDK ve .NET Framework 4.x kaynak araçları gerekir. PowerShell ile `./packaging/portable/build-windows.ps1` çalıştırın. ZIP yalnızca `otop.exe`, `overtop.exe` ve `portable.toml` içerir.
* macOS için `bash packaging/portable/build-macos.sh` çalıştırın. ZIP içinde evrensel `otop`, `OverTop.app` ve `portable.toml` bulunur.
* Dağıtım için `dist` altındaki sürümlü ZIP ile SHA-256 dosyasını kullanın. Çalışma klasöründeki `data` dizini yerel ayarları ve geçmişi tutar. Paket betikleri bu dizini arşive almaz.

Procmon süreç ve ağ değişimlerini 650 ms aralıklarla örnekler. Dizin bildirimleri ve kayıt defteri değişimlerinin sahibi bilinmeyebilir. G/Ç sayaçları hedef dosyayı göstermez. Sonlandır ve engelle seçeneği dosya taşımaz. Başarılı sonlandırmadan sonra ada göre kalıcı kural kaydeder. Otomatik engelleme yalnızca etkin uygulama modunda çalışır. macOS çekirdek ve bellek isteklerinde platformun QoS davranışı Windows’tan farklıdır.

## CLI Komut Özeti (`otop`)

```powershell
# Canlı İzleme ve Süreç Analizi
otop status
otop top --apps
otop list --sort cpu --limit 25
otop forensics <pid>
otop verify <dosya-veya-pid>
otop find-handle sqlite
otop close-handle <pid> 0x1A4
otop strings <pid> --filter http
otop hexdump <pid> 0x7ff6afa40000 --bytes 256

# Procmon, Güvenlik ve Araç Seti
otop procmon --duration 15s
otop risk-scan
otop clean-ram
otop users
otop tasks

# Governor, Spike Geçmişi, AI ve MCP
otop govern status
otop govern mode enforce
otop app-limit chrome --cpu 25 --memory-mb 2048 --eco
otop spikes --minutes 30
otop ai explain <pid>
otop ai advise
otop mcp --allow-control
```


## Lisans

[MIT](LICENSE)
