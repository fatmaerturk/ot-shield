# OT-Shield SPAN Sensor

Müşterinin OT ağından **SPAN/mirror** portuna kopyalanan canlı trafiği OT-Shield'a
besler. Trafiği dönüşümlü (rolling) pcap dosyaları olarak yakalar ve tamamlanan her
dosyayı backend'in `/api/upload/pcap` ucuna yükler. Yüklenen pcap, elle upload ile
**bire bir aynı** analiz pipeline'ından geçer: `PcapAnalysisService` → `dpi_events`
+ asset discovery + anomali kuralları. Yani canlı izleme, bugün çalışan ve test
edilmiş tek yolu (pcap pipeline) yeniden kullanarak elde edilir. Gecikme = rotasyon
penceresi (`ROTATE_SECONDS`, varsayılan 60 sn) → near-real-time.

## Gereksinimler

- **Python 3** + `requests` → `pip install requests`
- Yakalama aracı (canlı mod için):
  - **Linux:** `tcpdump` (`sudo apt install tcpdump`)
  - **Windows:** Wireshark + Npcap (kurulumla birlikte `dumpcap.exe` gelir)
- Sensör kutusu **SPAN/mirror portuna** bağlı olmalı; yakalama için **root/Administrator** gerekir.

## Kullanım

**0) Arayüzleri listele**
```
python span_sensor.py --list
```

**1) Tek dosya smoke-test (NIC gerektirmez — ÖNCE bunu çalıştır)**
Pipeline'ın uçtan uca çalıştığını tek bir pcap ile doğrular:
```
python span_sensor.py --once /yol/ornek.pcap
```
`Yuklendi: ... -> paket=N, asset-tespit=true` görürsen zincir çalışıyor. Ardından
OT-Shield UI'da **Assets** ve **Anomalies** sayfalarında yeni kayıtlar belirmeli.

**2) Canlı rolling capture (SPAN portundan)**
```
# Linux
sudo IFACE=eth0 python3 span_sensor.py --iface eth0
# Windows (yönetici PowerShell)
python span_sensor.py --iface "Ethernet"
```

**3) Sadece-yükleyici** (capture'ı başka bir süreç `SPOOL_DIR`'e yazıyorsa)
```
python span_sensor.py --upload-only
```

## Konfigürasyon (env ya da arg)

| Değişken | Varsayılan | Açıklama |
|---|---|---|
| `OTSHIELD_URL` | `http://localhost:8080` | Backend kök URL'i |
| `SENSOR_TOKEN` | *(boş)* | Upload ucu auth'luysa Bearer token |
| `IFACE` | — | Yakalama arayüzü (`--iface` ile de verilir) |
| `ROTATE_SECONDS` | `60` | Rotasyon penceresi |
| `SPOOL_DIR` | `<script>/spool` | Pcap spool klasörü |
| `BPF` | ICS portları | Capture filtresi; `""` = tüm trafik |
| `DELETE_AFTER` | `true` | Yüklenen dosyayı sil |
| `CAPTURE_CMD` | *(otomatik)* | `tcpdump`/`dumpcap` yolunu zorla |

Varsayılan BPF yalnız yaygın ICS/OT portlarını yakalar (502 Modbus · 102 S7 ·
2404 IEC-104 · 20000 DNP3 · 44818/2222 EtherNet/IP · 47808 BACnet · 4840 OPC-UA ·
161 SNMP · 789 Red Lion). Kurumsal gürültü böylece pipeline'a girmez.

## Önemli notlar

- **DPI dissector'lar belirli protokolleri anlar** (Modbus, S7comm doğrulandı). Mirror'da
  **ICS segmentini** kopyala; kurumsal trafik çoğunlukla parse edilmeden geçer.
- **Backend host'unda native pcap lib** (libpcap/Npcap) olmalı; yoksa `/api/upload/pcap`
  dosyayı parse etmeden boş döner (sensör ön-testte bunu uyarır).
- **Güvenlik (artık zorunlu):** `/api/upload/**` kimlik doğrulaması ister. Sensör,
  arayüzsüz çalıştığı için **özel bir sensör token'ı** ile kimliklenir:
  backend `.env`'inde **`SENSOR_INGEST_TOKEN`** üret (her dağıtım kendi değerini)
  ve **aynı** değeri sensörde **`SENSOR_TOKEN`** olarak ver. Honeypot ingest
  token'ından ayrıdır. Token boşsa sensör upload'ı **401** alır (tarayıcı
  login'li upload çalışmaya devam eder). Üret: `openssl rand -base64 36`.

## Servis olarak çalıştırma (Linux, systemd)

Hazır birim dosyası repoda: [`otshield-sensor.service`](./otshield-sensor.service).
Sırlar birim dosyasında değil, `/etc/otshield/sensor.env`'de tutulur (birim git'te,
env dosyası git dışında). Kısaca:

```bash
sudo mkdir -p /opt/otshield/sensor && sudo cp span_sensor.py /opt/otshield/sensor/
sudo cp otshield-sensor.service /etc/systemd/system/
sudo mkdir -p /etc/otshield
sudo tee /etc/otshield/sensor.env >/dev/null <<'EOF'
OTSHIELD_URL=https://soc.musteri.local
IFACE=eth0
SENSOR_TOKEN=<backend .env'deki SENSOR_INGEST_TOKEN ile AYNI>
SENSOR_ID=plant-a-span-01
ROTATE_SECONDS=60
EOF
sudo chmod 600 /etc/otshield/sensor.env
sudo systemctl daemon-reload && sudo systemctl enable --now otshield-sensor
journalctl -u otshield-sensor -f
```

Yüklenen her pcap, **Ingestion** sayfasında sensör adıyla (ve iface/host) görünür;
yeni asset/anomali sayıları o sensöre atfedilir.
