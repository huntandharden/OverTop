# Güvenlik politikası

## Açık bildirimi
Bir açık bulduysanız lütfen herkese açık issue açmayın. Depo sahibine özel bildirim gönderin (GitHub "Report a vulnerability" veya bakımcının e-postası). Bildirimde sürüm, platform, yeniden üretme adımları ve etkiyi belirtin. Hedef: 3 iş günü içinde yanıt, 90 gün içinde düzeltme ve koordineli açıklama.

## Tehdit modeli (özet)
- **Yerel HTTP sunucusu** yalnız `127.0.0.1`'e bağlanır. Oturum token'ı URL'de taşınmaz: başlatma URL'sindeki tek kullanımlık bilet HttpOnly+SameSite=Strict çereze çevrilir. `Host` loopback değilse reddedilir, durum değiştiren uç noktalar yalnız POST'tur, çerezli POST'lar CSRF başlığı ister. Yanıtlarda CSP vardır: `script-src 'self'; style-src 'self'`, satır içi betik ve stil yoktur.
- **Ayrıcalıklı servis** (Windows SYSTEM, macOS root) yalnız korumalı dizindeki kopya ikiliden çalışır. IPC kanalı kısıtlı DACL ve FIRST_PIPE_INSTANCE ile açılır; değiştirici komutlar yönetici istemci ister. Unix soketi 0600'dür.
- **Denetim kaydı:** her müdahale `governor_events` içinde SHA-256 zinciriyle bağlanır; `VerifyEventChain` kurcalamayı bulur. Zincir, kuyruğu baştan kuran bir saldırgana karşı koruma sağlamaz; baş hash'i dışarıya aktarın.
- **YZ sağlayıcıları:** uzak sağlayıcıya giden veri maskelenir; süreç adı ve komut satırı saldırgan kontrollü metin sayılır. Anahtarlar başlıkla gönderilir, URL'de değil.

## Bilinen sınırlar
Kod imzası ve SBOM henüz yok; yayın hattında zorunlu hale getirilmelidir. Windows ve macOS'a özgü sertleştirme kodu çapraz derlenmiş ama gerçek makinede otomatik test edilmemiştir.
