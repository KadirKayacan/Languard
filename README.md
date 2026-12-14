# Languard

**Languard**, yerel ağ keşfi, servis parmak izi analizi, pasif/aktif güvenlik denetimi ve ağ mühendisliği tanılama araçlarını tek çatı altında toplayan Android tabanlı bir **Ağ Güvenlik ve Topoloji Denetim** uygulamasıdır.

![Platform](https://img.shields.io/badge/Platform-Android-3DDC84?logo=android&logoColor=white)
![Language](https://img.shields.io/badge/Language-Kotlin-7F52FF?logo=kotlin&logoColor=white)
![UI](https://img.shields.io/badge/UI-Jetpack%20Compose%20(Material%203)-4285F4)
![Database](https://img.shields.io/badge/Storage-SQLite-003B57?logo=sqlite&logoColor=white)

---

## Temel Özellikler

### 1. Ağ Radarı, Parmak İzi & İnteraktif Topoloji
* **Çok Katmanlı Cihaz Keşfi:** Yerel alt ağ (`/24` ve dinamik CIDR) üzerinde paralel eşzamanlılık (`Semaphore`) ile ICMP Echo, TCP SYN/RST, SSDP/UPnP (`239.255.255.250:1900`), mDNS/Bonjour (`224.0.0.251:5353`), NetBIOS (`UDP 137`) ve Reverse DNS sorguları yürütür.
* **Pasif TTL & İşletim Sistemi Parmak İzi:** `/system/bin/ping` çıktısındaki IPv4 TTL değerleri (`TTL≤64` Unix/Linux/Android/Darwin, `TTL≤128` Windows, `TTL≤255` ağ donanımı), açık servis portları, banner yanıtları ve OUI MAC üretici veritabanını birleştirerek güven yüzdeli cihaz sınıflandırması yapar.
* **Çift Katmanlı Komşuluk Tablosu:** `/proc/net/arp` ve `/system/bin/ip neigh show` çıktılarından MAC adreslerini çözümler.
* **Yıldız Topoloji Haritası:** Ağ geçidi (Gateway) merkezli canlı cihaz düğümlerini risk ve çevrimiçi durumuna göre görselleştirir.

### 2. Canlı IDS Nöbetçi (Watchdog) & Baseline Analizi
* **Periyodik İzleme:** 45 saniyelik aralıklarla ağı otomatik denetler; ağa yeni katılan tanımsız cihazları tespit edip bildirim üretir.
* **Evil Twin / BSSID Koruması:** Bağlı olunan SSID için erişim noktası BSSID değişimlerini yakalar ve kritik güvenlik olayı oluşturur.
* **Baseline Mühürleme & Drift Tespiti:** Mevcut cihazların açık port profillerini referans olarak kilitler; sonraki taramalarda sonradan açılan portları *Yapılandırma Sapması (Baseline Drift)* olarak işaretler.

### 3. Cihaz Derin Denetim, CWE Analizi & Envanter (CRUD)
* **22 Kritik Servis & Banner Grabbing:** HTTP başlıkları ve `<title>` bilgisi, SSH/FTP/Telnet banner yanıtları ile X.509 SSL/TLS sertifika özetlerini (`CN`, `Org`, `SHA-256`) toplar.
* **CWE Eşleştirme & Hardening:** Açık tespit edilen her port için ilgili zafiyet sınıfını (ör. `CWE-319`, `CWE-307`, `CWE-284`) ve sıkılaştırma önerisini sunar.
* **Doğrulama Kanıt Zinciri (Raw Proof):** Cihazın hangi ağ kanıtlarıyla (ICMP RTT, TCP ACK/RST, mDNS/SSDP paketi, ARP kaydı) doğrulandığını adım adım listeler.
* **Kalıcı SQLite Envanteri:** Cihazlara özel takma ad, güven durumu (*Güvenilir*, *Tanımsız*, *Şüpheli*) ve teknik not atanabilir.

### 4. Ağ Güvenlik Denetimi & İmzalı Raporlama
* **Gateway Denetimi:** Ağ geçidindeki yönetim portlarını (`21, 22, 23, 53, 80, 443, 1900, 5000, 8080, 8443`) ve DNS yönlendirme durumunu tek seferde denetler.
* **DNS / MITM Testi:** Yerel ağ geçidi DNS yanıtlarını doğrudan `1.1.1.1` üzerinden gönderilen ham UDP Port 53 sorgularıyla karşılaştırarak Captive Portal veya DNS zehirlenmesi olasılığını analiz eder.
* **SHA-256 İmzalı Markdown & SIEM JSON Çıktısı:** Tüm topoloji, cihaz ve güvenlik olaylarını bütünlük doğrulama özetine sahip Markdown raporu veya JSON formatında dışa aktarır.

### 5. Network Mühendisi Araçları & NetShell Terminali
* **Linux NetShell Terminali:** `ifconfig`, `nmap`, `verify`, `router-audit`, `traceroute`, `nc` (Netcat), `dns-audit` ve `subnet` (CIDR hesaplayıcı) komutlarını destekleyen dahili konsol.
* **Ham UDP Port 53 DNS Çözümleyici:** İşletim sisteminin IPv6 filtrelemesini (`AI_ADDRCONFIG`) aşarak doğrudan `1.1.1.1` / `8.8.8.8` sunucularından `A (IPv4)`, `AAAA (IPv6)`, `MX`, `NS` ve `CNAME` kayıtlarını TTL süreleriyle sorgular.
* **Canlı Ping & Jitter Grafiği:** Min, ortalama, jitter ve paket kaybı metriklerini anlık dalga formu üzerinde çizer.
* **SSL / HTTP Başlık Denetçisi:** Self-signed sertifikalar dahil X.509 zincirini ve `HSTS`, `X-Frame-Options`, `CSP` güvenlik başlıklarını kontrol eder.
* **Wake-on-LAN (WoL) & Wi-Fi Sinyal Haritası:** UDP Port 9 üzerinden 102 baytlık Magic Packet gönderimi ve oda bazlı RSSI (dBm) sinyal ölçüm kaydı.

---

## Proje Mimarisi

```text
app/src/main/java/com/kayacan/languard/
├── data/
│   └── NetworkDatabaseHelper.kt     # SQLite veritabanı, cihaz envanteri, IDS uyarıları ve baseline yönetimi
├── model/
│   └── NetworkModels.kt             # Ağ telemetrisi, cihaz, port detayı, ping ve denetim veri modelleri
├── network/
│   └── NetworkScannerEngine.kt      # ICMP/TCP tarama, ham UDP DNS, SSL banner, mDNS/SSDP ve parmak izi motoru
├── ui/
│   ├── LanGuardScreens.kt           # Ağ Radarı, Topoloji Haritası, Cihaz Detayı, Güvenlik Denetimi ve Araçlar ekranları
│   └── theme/                       # Material 3 renk paleti ve tipografi tanımları
├── viewmodel/
│   └── NetworkViewModel.kt          # Coroutine/StateFlow durum yönetimi, IDS Watchdog ve NetShell komut yorumlayıcı
└── MainActivity.kt                  # İzin yönetimi, bildirim kanalı ve alt gezinme yapısı
```

---

## Gerekli Android İzinleri

* `INTERNET` & `ACCESS_NETWORK_STATE`: TCP/UDP soket sondaları, DNS sorguları ve HTTP/SSL denetimleri.
* `ACCESS_WIFI_STATE` & `CHANGE_WIFI_MULTICAST_STATE`: Bağlı ağ bilgileri (SSID, BSSID, frekans, kanal, RSSI) ve mDNS/SSDP keşfi.
* `ACCESS_FINE_LOCATION` / `ACCESS_COARSE_LOCATION` / `NEARBY_WIFI_DEVICES`: Android işletim sistemi politikaları gereği Wi-Fi SSID/BSSID bilgilerine erişim.
* `POST_NOTIFICATIONS`: Canlı IDS Nöbetçi (Watchdog) kritik uyarı bildirimleri.

---

## Kurulum ve Derleme

1. Depoyu klonlayın:
   ```bash
   git clone [https://github.com/KadirKayacan/Languard.git](https://github.com/KadirKayacan/Languard.git)
   ```
2. Projeyi **Android Studio** ile açın ve Gradle bağımlılıklarının eşitlenmesini bekleyin.
3. Minimum **Android 8.0 (API 26)** veya üzeri fiziksel bir Android cihaz bağlayıp **Run** ile uygulamayı derleyin. *(Yerel ağ taraması ve Wi-Fi telemetrisi için emülatör yerine fiziksel cihaz önerilir.)*

---

## Yasal Uyarı

Bu yazılım yalnızca **yetkili olduğunuz yerel ağlarda** güvenlik denetimi, ağ tanılama ve eğitim amaçlı kullanılmak üzere geliştirilmiştir. İzin alınmamış ağlarda veya sistemlerde gerçekleştirilen tarama işlemlerinin sorumluluğu kullanıcıya aittir.
