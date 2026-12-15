# OverTop | macOS ve Linux test kılavuzu

## Mac’te Codex için görev

> Bu klasörde OverTop kaynakları bulunuyor. Önce paket yapısını ve sürümü kontrol et. Uyumlu Mac üzerinde CLI, arayüz ve geçici veri dizini ile öz testi çalıştır. Kaynak derlemesi gerekirse aşağıdaki komutları kullan. Uygulama imzası engel çıkarırsa güvenlik ayarlarını değiştirme. Testi yerel derlemeyle sürdür ve iki sonucu ayrı raporla. Süreçlere müdahale etme, yönetici yetkisi isteme, servis kurma ve ham süreç verilerini, kullanıcı adını, yolları veya oturum bağlantısını rapora koyma.

## Paketle ilk kontrol

ZIP veya tar.gz dosyasını ve eşleşen .sha256 dosyasını aynı klasöre koyun. Mac’te `shasum -a 256 -c DOSYA.zip.sha256`, Linux’ta `sha256sum -c DOSYA.tar.gz.sha256` kullanın. Dosya adını gerçek arşivle değiştirin. Eşleşme yoksa devam etmeyin.

Arşivi yazılabilir bir klasöre çıkarın. Terminali `portable.toml` dosyasının bulunduğu klasörde açın. Aşağıdaki komutları normal kullanıcı olarak çalıştırın. İlk kontroller bir test dizini oluşturur.

```bash
uname -m
./otop version
check_dir="$(mktemp -d)"
if [ "$(uname -s)" = Darwin ]; then
  gui=./OverTop.app/Contents/MacOS/overtop
  plutil -lint OverTop.app/Contents/Info.plist
  file ./otop "$gui"
else
  gui=./overtop
fi
"$gui" --version
"$gui" --self-check --data-dir "$check_dir"
```

Sürümler eşleşmeli, öz test OK vermeli ve süreç sayısı sıfırdan büyük olmalı. Paket imzası, dağıtım güveni ve çalışma testi ayrı sonuçlardır. Mac test arşivi Windows’ta derlenmiş, Apple Developer ID ile imzalanmamış ve noter onayı almamıştır.

## Arayüz testi

Aynı terminalde `"$gui" --data-dir "$check_dir"` ile uygulamayı açın. Linux’ta masaüstü ve xdg-open gereklidir. Tarayıcıyı kendiniz açmak için `"$gui" --preview-port 8765 --data-dir "$check_dir"` seçeneği de vardır. Yalnızca aynı bilgisayardaki tarayıcıda terminalin verdiği yerel adresi açın. Adres özel oturum anahtarı içerir. Terminal çıktısını veya adresi paylaşmayın.

1. Genel bakışta CPU ve bellek örneklerinin güncellendiğini kontrol edin. Hakkında bölümünde platform ile sürümü doğrulayın.
2. Süreçler’de yalnızca OverTop’u bulun. Derin İnceleme’yi açın. Mac’te 10 sekmenin, Linux’ta Genel ve İş parçacıkları sekmelerinin göründüğünü kontrol edin. İş parçacıkları tablosunda arama, sayfalama ve pencere boyutu değişimini sınayın.
3. Yardım düğmesini ve F1’i deneyin. Mac klavyesinde Fn+F1 gerekebilir. İş parçacıkları konusunu doğrulayın ve Esc ile dönün.
4. Olay kaydedin, 15 saniye sonra zaman çizelgesini yenileyin. Yalnızca yerel rapor önizlemesini kontrol edin. Dahili WebKit penceresinde dosya indirme ve onay iletişim kutularını ayrıca doğrulayın.
5. Normal çıkış yapın. Linux ve önizleme modunda Ctrl+C kullanın. Açtığınız test dizini dışında veri veya ayar değiştirmeyin.

## Kaynaktan Mac derlemesi

Kaynak arşivini açıp `go.mod` bulunan dizine geçin. Go sürümünü `go.mod` ile karşılaştırın. Yerel Cocoa derlemesi için Xcode Command Line Tools gerekir. Go modüllerinin ilk temini ağ erişimi gerektirebilir.

```bash
go version
go mod verify
go test -count=1 ./...
bash packaging/portable/build-macos.sh
```

Betik Apple Silicon ve Intel için Objective-C ve WebKit uygulamasını `dist` altında üretir. Başarılıysa `dist/overtop-portable-macos-universal` klasöründe ilk kontrolleri tekrarlayın.

## Çapraz derleme

Go ve Python 3 ile proje kökünde `python3 packaging/portable/build-unix-test.py all` çalıştırın. Tek hedef için `macos`, `linux-amd64` veya `linux-arm64` kullanın. Mac çapraz derlemesi Cocoa ve WebKit’i purego üzerinden çağırır. Yerel Mac derlemesi ayrı bir Objective-C pencere katmanı kullanır.

## Geri bildirim

İşletim sistemi, işlemci mimarisi, paket adı, test adımı, beklenen davranış ve gözlenen sonucu belirtin. Kişisel bilgi içermeyen hata metnini ekleyin. Kullanıcı ayarlarını, veritabanını veya önbelleği göndermeyin.
