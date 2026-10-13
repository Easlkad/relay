# relay

Postgres ve [conveyor](../conveyor) üzerinde güvenilir webhook teslim servisi.
Bir olayı abone olan her endpoint'e imzalı olarak ulaştırır. Alıcı yavaşsa,
kapalıysa ya da hata veriyorsa artan aralıklarla yeniden dener, sonunda
dead-letter'a alır. Her denemenin kaydını tutar.

## Hızlı başlangıç (Windows + WSL Docker)

```powershell
wsl -d Ubuntu -- bash -lc 'cd /mnt/d/Personal/relay && docker compose up -d --wait'
$env:DATABASE_URL = 'postgres://relay:relay@127.0.0.1:55433/relay?sslmode=disable'
$env:RELAY_API_KEY = 'dev'
go run ./cmd/relay serve -schedule 1s,2s,4s -breaker 3 -cooldown 5s   # worker + API + dashboard
```

Dashboard: <http://127.0.0.1:8084>. Buradan endpoint eklenebilir, olay
gönderilebilir, teslimatların zaman çizelgesi canlı izlenebilir. Endpoint
ekledikten sonra gösterilen secret ile test alıcısını başlatın:

```powershell
go run ./cmd/relay receiver -secret whsec_... -fail 0.5     # ayrı terminal
```

CLI de aynı işleri yapar: `endpoint add|list|rotate|enable|disable`, `send`,
`deliveries`, `attempts`, `resend`, `worker` (yalnız worker), `migrate`.

Testler (gerçek Postgres; `DATABASE_URL` yoksa entegrasyon testleri skip olur):

```powershell
go test -count=1 ./...
wsl -d Ubuntu -- bash /mnt/d/Personal/relay/scripts/verify.sh   # gofmt + vet + race, Docker'da
```

## Canlı demo (`relay demo`)

`relay demo` herkese açık demo modudur: worker, demo modunda dashboard ve aynı
süreçte loopback adresinde (`127.0.0.1:9100`) çalışan beş demo alıcısı. Her
olay beşine birden gider; olay sayfası beş zaman çizelgesini canlı gösterir.

| Alıcı | Davranış | Gösterdiği |
|---|---|---|
| Healthy | İmzayı doğrular, hemen 200 | Normal yol |
| Flaky | İsteklerin yarısına rastgele 500 | Jitter'lı backoff ile retry |
| Slow | Yeni mesaj 5 sn sürer (relay 3 sn bekler) ama işlenir | Zaman aşımı, at-least-once, alıcıda `webhook-id` ile tekilleştirme |
| Outage | Mesajı ilk gördükten sonra 10 sn boyunca 503 | Kesinti boyunca backoff, sonra başarı |
| Wrong secret | Başka bir secret ile doğrular, 401 | 4xx'in kalıcı sayılması, dead-letter, elle yeniden gönderme |

Alıcıların durumu mesaj başınadır, bu yüzden ziyaretçiler birbirini etkilemez.
Paylaşılan tek şey endpoint'lerin circuit breaker'ıdır, gerçekte de böyledir.

Demo modunda neler değişir:
- Endpoint'ler sabittir. Ekleme, devre dışı bırakma ve rotasyon rotaları
  kayıtlı değildir; secret hiç gösterilmez. Başlangıçta demo dışındaki
  endpoint'ler devre dışı bırakılır. JSON API yoktur.
- Ziyaretçi yalnızca olay tipini seçer. Payload, tip ve formun idempotency
  anahtarından üretilir. Bu yüzden aynı form iki kez gönderilirse olay bir kez
  yayınlanır. Ziyaretçi metni sayfada hiçbir zaman gösterilmez.
- IP başına 10 dakikada 12 olay ve 12 yeniden gönderme sınırı vardır. IP'nin
  yalnızca hash'i bellekte tutulur, loglanmaz. İstemci IP'si `CLIENT_IP_HEADER`
  ile alınır. 300 teslimat beklemedeyken yeni olay kabul edilmez.
- Kısa takvim kullanılır: retry aralıkları 2, 4, 8 ve 16 sn, zaman aşımı 3 sn,
  breaker 15 sn ile en çok 2 dk arasında. Son 100 olay ve en çok 1 saatlik veri
  tutulur, bitmiş conveyor işleri de silinir (`-keep`, `-max-age`). Bayrakların
  hepsi `worker` ile aynıdır.

```powershell
$env:DATABASE_URL = 'postgres://relay:relay@127.0.0.1:55433/relay?sslmode=disable&search_path=relay_demo'
go run ./cmd/relay demo -addr 127.0.0.1:8094
```

Vitrinde (`relay.easlkad.live`), showcase'in Postgres'inde ayrı bir şema ve
yalnız o şemaya yetkili bir rol ile, internal ağda çalışır. Ayrıntılar
showcase reposunda.

## HTTP API

Tüm istekler `Authorization: Bearer $RELAY_API_KEY` ister. Anahtar
tanımlı değilse API kapalıdır (503).

| İstek | İş |
|---|---|
| `POST /api/events` | `{"type","data"}`; `Idempotency-Key` başlığı. Yeni olay 201, tekrar 200 + `Idempotent-Replayed: true`, farklı içerikle aynı anahtar 409 |
| `GET /api/events/{evt_id}` | Olay, imzalanan gövde ve teslimatları |
| `POST /api/endpoints` | `{"url","event_types"}`; secret yalnız bu yanıtta döner |
| `GET /api/endpoints` | Endpoint'ler, circuit durumu, rotasyon bitişi (secret yok) |
| `PATCH /api/endpoints/{id}` | `{"active": false}` |
| `POST /api/endpoints/{id}/rotate` | `{"grace_seconds": 86400}` (varsayılan 24 sa, 0 = eskisi hemen düşer); yeni secret döner |
| `GET /api/deliveries?state=&endpoint_id=&limit=` | Son teslimatlar |
| `GET /api/deliveries/{id}` | Teslimat + deneme geçmişi |
| `POST /api/deliveries/{id}/resend` | Dead teslimatı yeniden kuyruğa alır (202); değilse 409 |

```powershell
curl.exe -H "Authorization: Bearer dev" -H "Idempotency-Key: order-1-paid" `
  -d '{"type":"order.paid","data":{"order_id":1}}' http://127.0.0.1:8084/api/events
```

Dashboard'da giriş yok; yalnız güvenilir ağda açın. Formlar cross-origin
POST'a karşı korunur (`http.CrossOriginProtection`), sayfalar katı CSP ile
sunulur.

## Nasıl çalışır

- **Olay alma:** `Publish` olayı, abone olan her aktif endpoint için bir
  teslimatı ve ilk deneme işini **tek transaction'da** yazar. Olay kaydedilip
  işin kaybolması ya da tersi mümkün değildir.
- **Idempotency:** Aynı idempotency anahtarıyla yapılan tekrar istek ilk olayı
  döndürür ve yeni teslimat oluşturmaz. Aynı anahtar farklı içerikle gelirse
  hata döner. Eşzamanlı isteklerde de yalnız tek olay oluşur.
- **Deneme başına iş:** Her deneme ayrı bir conveyor işidir. İş, denemenin
  sonucunu yazar ve gerekiyorsa sonraki denemeyi `RunAt` ile **aynı
  transaction'da** kuyruğa ekler. Böylece backoff, kalıcı hata ayrımı ve
  `Retry-After` relay'in kontrolündedir. conveyor'ın kendi retry'ı yalnız
  altyapı hataları (DB bağlantısı, lease kaybı) için kullanılır.
- **Tekrar çalışmaya karşı koruma:** Deneme kaydı yalnız teslimat hâlâ
  `attempts = n-1` durumundaysa yazılır. Zaten kaydedilmiş bir deneme için
  yeniden çalışan iş tekrar gönderim yapmaz. İş anahtarı
  `delivery:<id>:<deneme>` aynı denemenin iki kez kuyruğa girmesini engeller.
- **Retry politikası:** Varsayılan 5sn, 30sn, 2dk, 10dk, 30dk, 1sa, 3sa, 6sa
  (±%20 jitter; toplam 9 deneme, yaklaşık 11 saat). Ağ hatası, zaman aşımı,
  5xx, 408 ve 429 yeniden denenir. Diğer 4xx yanıtlar kalıcı kabul edilir ve
  teslimat hemen dead-letter'a alınır. 3xx yönlendirmeler takip edilmez,
  başarısız sayılır.
- **Elle yeniden gönderme:** Dead bir teslimat `pending`'e döner,
  `budget_start` o anki deneme sayısına çekilir. Retry politikası bu noktadan
  sonraki denemelere yeniden tam uygulanır. Deneme numaraları kaldığı yerden
  artar ve geçmiş korunur. Pasif endpoint'e yeniden gönderim reddedilir.
- **Circuit breaker:** Bir endpoint'te art arda 5 istek başarısız olursa
  devre 30 sn açılır. Açıkken gelen denemeler **deneme harcamadan**
  ertelenir. Süre dolunca devre yarı açık olur ve tek bir deneme probe
  hakkını atomik olarak alır (kira: zaman aşımı + 1 sn). Probe başarılı olursa
  devre kapanır, başarısız olursa bekleme ikiye katlanır (en çok 10 dk). Devre
  açılmadan önce yola çıkmış isteklerin hataları devreyi uzatmaz. Bekleyen
  denemelere jitter eklenir.
- **Reconciler:** Altyapı hataları yüzünden conveyor bir işi 5 denemeden sonra
  bırakırsa teslimat sonsuza kadar `pending` kalabilir. Dakikada bir çalışan
  periyodik iş, deneme zamanını 10 dk'dan fazla geçmiş ve canlı işi olmayan
  teslimatları yeniden kuyruğa alır.

## Teslim garantisi

**At-least-once.** Alıcı 2xx döndürdükten sonra sonuç kaydedilemeden süreç
çökerse aynı mesaj yeniden gönderilir. Alıcı `webhook-id` ile tekilleştirmelidir;
bu değer bir olayın tüm denemelerinde aynıdır. **Sıralama garantisi yoktur.**
Exactly-once iddiası yoktur.

## İmza (Standard Webhooks)

[Standard Webhooks](https://www.standardwebhooks.com) formatı kullanılır:

```
webhook-id:        evt_...
webhook-timestamp: 1700000000          (deneme anı, unix saniye)
webhook-signature: v1,<base64 HMAC-SHA256("id.timestamp.body")>
```

Secret `whsec_<base64>` biçimindedir. Rotasyonda eski secret geçiş süresi
boyunca (varsayılan 24 sa) imzalamaya devam eder; iki imza
boşlukla ayrılarak birlikte gönderilir, alıcı hangisini tutuyorsa onunla
doğrular. Spesifikasyonun test vektörü
`signing` testlerindedir. Alıcı tarafı için `verify` paketi var:

```go
v, _ := verify.New(secret)               // varsayılan replay penceresi ±5 dk
id, err := v.Verify(r.Header, rawBody)   // id ile tekilleştirin
```

Gövde Standard Webhooks zarfıdır: `{"type":…,"timestamp":…,"data":…}`.

## Paketler

| Paket | İş |
|---|---|
| `signing` | Secret üretme, imzalama, imza eşleştirme |
| `verify` | Alıcı tarafı doğrulama + replay penceresi |
| `store` | Şema, endpoint/olay/teslimat/deneme sorguları |
| `delivery` | HTTP gönderici, retry politikası, circuit breaker, conveyor işleri, `Publish`, `Resend`, reconciler, saklama temizliği |
| `api` | JSON API (Bearer anahtar) |
| `web` | htmx dashboard (html/template, gömülü statik dosyalar), olay sayfası, demo modu, IP başına rate limit |
| `demo` | Beş demo alıcısı ve demo endpoint'lerinin kurulumu |
| `internal/testdb` | Testler için geçici Postgres şeması |
| `cmd/relay` | CLI: serve, demo, worker, migrate, endpoint, send, deliveries, attempts, resend, receiver |
