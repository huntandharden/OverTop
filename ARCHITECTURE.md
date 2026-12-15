# OverTop Mimarisi

> Sürüm: 1.0.0 (`internal/version/VERSION`) · Go 1.26 · Modül: `github.com/huntandharden/OverTop`
> Bu belge kodun 2026-12-14 tarihli hâlini anlatır. Kod değiştikçe ilgili bölümü güncelleyin.

## 1. Amaç ve kapsam

OverTop; Görev Yöneticisi, Process Explorer, Procmon ve System Informer yeteneklerini tek bir **taşınabilir** (kurulumsuz, harici sürücü veya DLL gerektirmeyen) araçta birleştirir. İki hedef kitlesi vardır:

- **Sorun giderme:** Kaynak kullanımı, ani yükselme (spike) analizi, kaynak yöneticisi (governor), olay kaydı ve geriye dönük inceleme.
- **Güvenlik analizi:** Süreç adli incelemesi (imza, bellek haritası, RWX bölgeleri, handle, token), risk taraması, canlı etkinlik izleme.

Platform durumu:

| Platform | İzleme | Denetim (kill, öncelik, governor vb.) | Derin inceleme |
|---|---|---|---|
| Windows 10/11 amd64 | Tam | Tam | 10 sekmenin tamamı |
| macOS (arm64 + amd64 evrensel) | Tam | Tam (QoS davranışı farklı) | Çoğu sekme |
| Linux amd64/arm64 | Tam | **Yok** (`unavailable_linux.go` hata döner) | Genel + İş parçacıkları |

Ürün hedefi üç platformun eşit öncelikte olmasıdır; Linux denetim eksikliği bilinen bir açıktır.

## 2. Çalıştırılabilir dosyalar

```
cmd/otop      → CLI (otop / otop.exe). Tüm komutlar main.go içindeki switch'ten dağılır.
cmd/overtop   → Masaüstü uygulaması (overtop.exe / OverTop.app / Linux'ta tarayıcı).
```

İkisi de aynı iç paketleri kullanır. Ortak başlatma sırası:

```
portable.Resolve()        → çalışma modu, veri dizini, config/db/IPC yolları
portable.LoadOrInitConfig → data/config.toml (yoksa DefaultConfig yazılır)
storage.Open              → data/history.db (SQLite, saf Go: modernc.org/sqlite)
platform.New()            → işletim sistemine özel hal.Provider
core.NewSampler           → örnekleme + halka tampon
engine.New / Start        → örnekleme döngüsü + governor + isteğe bağlı IPC
gui.NewServer / StartListener (yalnız overtop) → 127.0.0.1 üzerinde HTTP + SSE
gui.OpenNativeWindow      → WebView2 / WKWebView / xdg-open
```

`overtop --self-check` aynı zinciri pencere açmadan çalıştırır; CI ve paket testi için kullanılır.

## 3. Katmanlar

```
┌──────────────────────────────────────────────────────────────────────┐
│ Sunum      gui/assets (HTML/JS/CSS, gömülü)   cmd/otop (CLI)   mcp     │
├──────────────────────────────────────────────────────────────────────┤
│ Uygulama   gui/server.go (REST+SSE)  engine (döngü, IPC)  ai  toolkit  │
│            procmon  policy (governor)  gui/incidents, profiles, workloads│
├──────────────────────────────────────────────────────────────────────┤
│ Çekirdek   core (Sampler, WorkspaceSnapshot, ağaç, gruplama)  storage  │
├──────────────────────────────────────────────────────────────────────┤
│ HAL        hal.Provider arayüzü + hal/types.go                         │
├──────────────────────────────────────────────────────────────────────┤
│ Platform   platform/windows  platform/darwin  platform/linux  service  │
│            docker (dial_unix / dial_windows)  portable (elevated_*)    │
└──────────────────────────────────────────────────────────────────────┘
```

Kural: Üst katmanlar işletim sistemi çağrısı yapmaz. Her OS'e özel kod `hal.Provider` arkasında veya `_windows.go` / `_darwin.go` / `_unix.go` / `_linux.go` dosyalarında, derleme etiketleriyle ayrılır.

## 4. Paketler

### `internal/hal` — Donanım soyutlama katmanı
- `provider.go`: `Provider` arayüzü. Telemetri (`SampleSystem`, `ListProcesses`, `ListPorts`, `ReadSensors`, `HardwareInfo`), envanter (başlangıç öğeleri, servisler, uygulamalar, oturumlar, zamanlanmış görevler), adli inceleme (`InspectProcessForensics`, `VerifyFileSignature`, `FindHandlesAndDLLs`, `CloseRemoteHandle`, `ScanProcessStrings`, `ReadProcessMemoryHex`, `SetProcessPrivilege`, thread askıya alma) ve denetim (`KillProcess`, `SetPriority`, `SetEcoMode`, `SetAffinity`, `SetCPUCap`, `TrimWorkingSet` …).
- `types.go`, `forensics.go`: Paylaşılan veri tipleri. JSON etiketleri hem UI hem MCP hem CLI `--json` çıktısının sözleşmesidir; alan adını değiştirmek UI'yı bozar.

### `internal/platform/{windows,darwin,linux}`
- **windows:** Win32/NT API'leri `golang.org/x/sys/windows` ile. Job Object ile CPU sınırı, EcoQoS, `WinVerifyTrust`, `NtQuerySystemInformation` handle taraması, `ReadProcessMemory`, wait chain. `CGO_ENABLED=0`.
- **darwin:** libproc/Mach/IOKit/AppleSMC; `purego` ile cgo'suz çağrı (CLI cgo'suz derlenir). `codesign` doğrulaması. GUI (`OverTop.app`) WKWebView için cgo ile derlenir.
- **linux:** `/proc` tabanlı izleme. Denetim ve çoğu adli fonksiyon `unavailable_linux.go` üzerinden hata döner.
- `platform/factory_*.go`: `platform.New()` doğru sağlayıcıyı seçer.

### `internal/core`
- `Sampler.Collect`: Sağlayıcıdan sistem ve süreç örneği alır, önceki sayaçlarla farkı hesaplayıp CPU yüzdesi ve G/Ç hızını üretir, `WorkspaceSnapshot` oluşturur, halka tampona (`RingBufferPoints`, varsayılan 300) ve SQLite'a yazar.
- Süreç ağacı (`BuildProcessTree`), uygulama gruplama (`GroupByApp`), sıralama ve filtreleme burada.

### `internal/engine`
- `runtime.go`: Ana döngü. Varsayılan 1000 ms; UI görünmüyorsa ve uygulama modu kapalıysa boşta aralığına düşer (`SetIdle`). Her adımda: örnekle → `policy.Evaluate` → kuru çalıştırma (dry-run) ise yalnızca olay yaz, değilse uygula.
- `applied.go`: Uygulanan her müdahale için geri alma yükümlülüğü tutar. PID yeniden kullanımına karşı süreç kimliği (PID + başlangıç zamanı) doğrulanır. Çıkışta `releaseAll` tüm sınırları kaldırır.
- `ipc*.go`: CLI/GUI ile arka plan servisi arasında yerel RPC. Windows'ta adlandırılmış kanal (`\\.\pipe\overtop-daemon` / `overtop-portable`), Unix'te soket. Uzunluk önekli JSON çerçeve, en fazla 16 MiB. Komutlar: `ping`, `get_status`, `get_snapshot`, `list_events`, `query_spikes`, `set_dry_run`, `reload_config`.

### `internal/policy` — Kaynak yöneticisi (Governor)
- `Evaluator.Evaluate(snapshot) []Decision`. Dört değerlendirici:
  1. **CPU merdiveni:** `HighCPUPercent` (85) üstünde `SustainedSeconds` (8) kalan süreç sırayla: öncelik düşür → EcoQoS → %50 göreli sınır → %25 göreli sınır.
  2. **Kurtarma çekirdeği (rescue):** Sistem CPU'su %92'yi geçince ön plan için çekirdek ayırır, %75'in altında bırakır.
  3. **Bellek koruması:** %88 kullanımda arka plan çalışma kümesini kırpar.
  4. **Uygulama bütçeleri:** `app-limit` kurallarıyla grup başına CPU/RAM sınırı.
- Korunan süreçler (`ShieldedProcesses`, `ExemptApps`, ön plan) asla hedeflenmez. Varsayılan `DryRun = true`.

### `internal/procmon`
- Sürücüsüz etkinlik izleyici. Süreç ve ağ değişimleri 650 ms'de bir anlık görüntü farkıyla bulunur. Dosya sistemi Windows'ta `ReadDirectoryChangesW`, Unix'te dizin yoklaması. Kayıt defteri seçili anahtarların periyodik okunması (Windows), plist dizinleri (macOS).
- Include/Exclude filtreleri (`MatchesFilter`), süreç etkinlik özeti, sınırlı halka tampon.
- **Sınır:** Yoklama tabanlı olduğu için kısa ömürlü süreçler kaçabilir, dosya olayının sahibi bilinmeyebilir. ETW (Windows) / Endpoint Security (macOS) / eBPF (Linux) yol haritasında.

### `internal/storage`
- SQLite tabloları: `system_samples`, `process_spikes`, `governor_events`, `incidents`.
- `AttributeSpike`: Bir zaman aralığında en çok kaynak tüketen süreçleri bulur.
- `PruneOlderThan`: `HistoryRetention` (72 saat) dışını temizler; başlangıçta ve 30 dakikada bir çalışır.

### `internal/gui`
- `server.go`: `127.0.0.1:<rastgele port>` üzerinde HTTP. Oturum başına rastgele token; başlatma URL'sinde yalnız tek kullanımlık `?ticket=` bulunur, sunucu bunu HttpOnly+SameSite=Strict çereze çevirip temiz URL'ye yönlendirir. `auth` `X-OverTop-Token` başlığını (CLI/MCP/test) veya çerezi kabul eder; çerezle yapılan durum değişiklikleri `X-OverTop-CSRF` başlığı ve aynı-origin `Origin` ister. Durum değiştiren uç noktalar yalnız POST'tur (`security.go`). Her yanıta CSP ve sertleştirme başlıkları eklenir, `Host` yalnız loopback olabilir (DNS rebinding). Linux'ta yıkıcı uç noktalar 501 döner.
  - `/api/stream`: SSE ile her döngüde telemetri. Görünüm adına göre (dashboard / explorer) yük boyutu küçültülür.
  - `/api/process/*`, `/api/thread/action`, `/api/handle*`, `/api/privilege/toggle`: Derin inceleme ve denetim.
  - `/api/procmon/*`, `/api/spikes`, `/api/events`, `/api/governor/update`, `/api/incidents*`, `/api/profiles`, `/api/workloads`.
  - `/api/toolkit/*`, `/api/docker*`, `/api/services*`, `/api/startup*`, `/api/tasks`, `/api/users`, `/api/apps`, `/api/hardware`, `/api/ai/*`, `/api/settings`.
- `incidents.go`: Ctrl+Shift+S ile işaretlenen anın önceki 60 / sonraki 15 saniyesini kaydeder (en fazla 12 kayıt, örnek başına en fazla 1024 süreç). Anonim destek raporu (HTML/JSON).
- `profiles.go`: Toplantı, oyun, geliştirme, yerel YZ, video, pil profilleri; Windows'ta 1–60 dakikalık geri alınabilir öncelik denemesi.
- `workloads.go`, `distros_*.go`: Ana sistem / WSL / Docker Compose / yerel YZ süreçlerinin ayrıştırılması (ada dayalı tahmin).
- `host_*.go`: Yerel pencere. Windows WebView2 (profil `data/ui-cache`), macOS WKWebView (cgo), Linux `xdg-open`.
- `tray_*.go`: Windows sistem tepsisi.
- `assets/`: `embed` ile ikiliye gömülü arayüz. `app.js` (ana uygulama), `inspector.js/css` (Derin İnceleme), `studio.js/css` (olaylar, profiller, iş yükleri), `modals.js`, `help.js` + `guide-topics.js` (F1 yardımı), `i18n.js` (TR/EN/DE/FR/ES).

### `internal/mcp`
- stdio üzerinde JSON-RPC 2.0 MCP sunucusu (`otop mcp`). Salt okunur araçlar: `system_status`, `list_processes`, `inspect_process`, `list_ports`, `recent_spikes`, `governor_events`, `list_containers`, `process_forensics`, `find_handle_or_dll`, `scan_security_risks`.
- `--allow-control` verilirse ek olarak: `set_efficiency_mode`, `set_cpu_cap`, `trim_process_memory`, `kill_process`.

### `internal/ai`
- `client.go`: Ollama (varsayılan, `127.0.0.1:11434`), OpenAI uyumlu, Anthropic ve Gemini. LLM erişilemezse çevrimdışı kural tabanlı açıklama döner.
- `masker.go`: `MaskSensitive` düzenli ifadelerle gizli değerleri maskeler; istemler "fenced" (veri bloğu ayrı) kurulur. `MaskSensitive = true` varsayılan.

### `internal/toolkit`
- Risk taraması (ad taklidi, Temp'ten çalışma, imzasız ikili, özel RWX; sezgisel), RAM temizleme, disk önbellek temizliği, ağ bağdaştırıcıları, TCP gecikme ölçümü.

### `internal/docker`
- Docker CLI gerektirmeden Engine API'ye soket/kanal üzerinden bağlanır; konteyner listesi ve son 200 satır log.

### `internal/service`
- Windows servisi (SCM), macOS launchd, Linux systemd kurulum/kaldırma. Windows'ta Görev Yöneticisi yerine geçme (`SetTaskManagerReplacement`).

### `internal/portable`
- Çalışma modu: Taşınabilir (varsayılan; veri `exe yanındaki ./data`) veya kurulu (sistem program klasöründe ve `portable.toml` yoksa; veri `%ProgramData%\OverTop`, `/Library/Application Support/OverTop`, `/var/lib/overtop`).
- `config.toml` bölümleri: `general`, `sampling`, `governor`, `rescue`, `memory`, `ai`.
- `elevated_*.go`: Yönetici/root tespiti.

### `internal/version`
- Tek sürüm kaynağı `VERSION`. CLI, GUI, MCP, macOS `Info.plist` ve paket adı buradan okur.

## 5. Veri akışı

```
          ┌──────────── engine döngüsü (1 sn / boşta daha seyrek) ───────────┐
OS API ─► hal.Provider ─► core.Sampler ─► WorkspaceSnapshot ─┬─► halka tampon
                                                            ├─► storage (SQLite)
                                                            ├─► policy.Evaluate ─► Decision
                                                            │        └─► engine.apply / dry-run olay
                                                            ├─► gui SSE /api/stream ─► WebView
                                                            └─► IPC get_snapshot ─► otop CLI
procmon (650 ms yoklama + dosya/kayıt izleyiciler) ─► olay tamponu ─► /api/procmon/*
```

Kullanıcı eylemleri (kill, handle kapatma, öncelik vb.) UI'dan REST ile, CLI'dan doğrudan sağlayıcıya veya IPC ile, MCP'den `--allow-control` ile gelir. Hepsi sonunda `hal.Provider` yöntemlerini çağırır.

## 6. Güven sınırları (güvenlik modeli)

> Not: Aşağıdaki tablo 2026-12-14 başlangıç durumunu anlatır. Token, CSP, IPC DACL ve servis yolu maddeleri sonradan giderildi; güncel model için [SECURITY.md](SECURITY.md) ve [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md) dosyalarına bakın.

| Sınır | Mevcut koruma | Bilinen zayıflık (yol haritası) |
|---|---|---|
| WebView ↔ yerel HTTP | Yalnız `127.0.0.1`, oturum token'ı | Token URL'de (WebView geçmişine yazılıyor); CSP yok; `onclick="fn('${esc(x)}')"` kalıbında `esc` tek tırnağı kaçırmıyor (süreç adıyla enjeksiyon) |
| CLI/GUI ↔ servis IPC | Yerel kanal/soket | Windows kanalında varsayılan DACL, `FIRST_PIPE_INSTANCE` yok |
| Servis kurulumu | SCM/launchd/systemd | `os.Executable()` yolu kullanıcı yazılabilir olabilir (SYSTEM servisi); ProgramData ACL kalıtımı |
| MCP | Denetim araçları `--allow-control` ile açılır | İstemci kimliği yok, eylem onayı yok |
| AI | Maskeleme + fenced prompt | Maskeleme yalnız regex; uzak sağlayıcıya veri çıkışı |
| Dağıtım | SHA-256 dosyası | Kod imzası / notarization yok, SBOM yok |
| Algılama | Sezgisel risk taraması, yoklamalı procmon | ETW/ES/eBPF yok, kural motoru (Sigma/YARA) yok |

Ayrıntılı plan: proje yol haritası belgesi (4 faz: sertleştirme → ETW görünürlüğü → algılama/DFIR → YZ + kurumsal).

## 7. Performans hedefleri

- Boşta: **< %1 CPU**, **< 150 MB RAM**.
- Benchmark'lar: `internal/core/benchmark_test.go`, `internal/gui/benchmark_test.go`, `internal/engine` `BenchmarkPolicy400`. Windows ölçümü: `tools/measure/measure.ps1`.
- SSE yükü görünüme göre küçültülür; UI gizliyken örnekleme seyrekleşir.

## 8. Derleme, test, paketleme

```bash
go build ./...                                   # yerel platform
GOOS=windows go build ./... && GOOS=darwin go build ./cmd/otop   # çapraz kontrol
go test ./...                                    # Linux'ta geçer (2026-12-14)
go vet ./...
```

- Windows paketi: `packaging/portable/build-windows.ps1` (`CGO_ENABLED=0`, GUI `-H=windowsgui`, kaynak/ikon için Windows SDK).
- macOS paketi: `packaging/portable/build-macos.sh` (CLI cgo'suz, GUI cgo'lu; `lipo` ile evrensel).
- Linux test paketi: `packaging/portable/build-unix-test.py`.
- Çıktı: `dist/overtop-<sürüm>-portable-<os>-<arch>.{zip,tar.gz}` + `.sha256`. `data/` arşive girmez.
- Kurulum betikleri: `packaging/installers/`.

## 9. Bilinen boşluklar

- CI iş akışı `.github/workflows/ci.yml` içinde tanımlıdır, henüz çalıştırılmadı.
- Linux'ta denetim ve derin incelemenin çoğu yok.
- `provider_darwin.go` içinde `go vet` iki `unsafe.Pointer` uyarısı veriyor.
- `dist/` derleme çıktısıdır ve depoya girmez (`.gitignore`).


## 8. Sonradan eklenen paketler
- `internal/events`: yerel süreç olay akışı (ETW / Linux proc connector). `procmon` açıkken bunu kullanır, yoksa yoklama.
- `internal/detect`: MITRE etiketli, açıklamalı davranış kuralları. `internal/snapshot`: iki durum arası fark. `internal/triage`: delil paketi + manifest. `internal/export`: ECS dışa aktarma. `internal/reputation`: hash ve isteğe bağlı çevrimiçi sorgu.
- `storage/auditchain.go`: `governor_events` için SHA-256 zinciri ve "ilk görülme" tablosu.
- `gui/security.go`: oturum çerezi, CSP, Host/CSRF denetimi, salt okunur mod. `gui/assets/actions.js`: satır içi işleyici yerine kısıtlı eylem yorumlayıcısı.

## 9. Kalıcılık ve tasarım önerileri
Kalıcılık toplayıcıları `ListStartupItems`/`ListScheduledTasks` çıktısına eklenir (Windows `extraPersistence`, Linux `extraStartupItems`/`extraScheduledTasks`).
