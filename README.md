# FT SSH SlowDNS

Installer VPS + panel web + APK untuk tunnel **SlowDNS ke OpenSSH port 22** —
dibangun dari nol (MIT, tanpa lisensi vendor), terinspirasi pola jaringan
DeemXray Ku: domain NS didelegasikan ke VPS, tunnel berjalan di UDP 53,
bedanya di sini targetnya **SSH asli**, bukan Xray/VLESS.

```
APK / ftssh-client                 VPS publik
┌──────────────────┐  query DNS   ┌────────────────────────────┐
│ 127.0.0.1:2222   │ ───────────► │ ftssh-server (UDP 53)      │
│ (listener lokal) │  UDP 53      │   domain=ns-…              │
│       ▲          │ ◄─────────── │        │                   │
└───────┼──────────┘  jaw. QType  │        ▼                   │
        │ ssh -N/-D               │ OpenSSH 127.0.0.1:22      │
   aplikasi SSH                   │ Panel HTTPS :443           │
                                └────────────────────────────┘
```

## Fitur

- **SSH port 22**: tunnel meneruskan stream TCP ke OpenSSH lokal
  (`127.0.0.1:22`); panel membuat user Linux SSH sungguhan (forward-only,
  shell nologin) lengkap dengan masa aktif, blokir, dan rotasi password.
- **Pilihan QType (97 QType)**: dropdown di APK & panel mencakup seluruh
  daftar yang diminta — `A SOA NS CNAME MR WKS MX MINFO RP NSAP KEY SIG TXT
  PX GPOS AAAA NXT EID ATMA LOC SRV MF NIMLOC MD RT PTR IPSECKEY DS NAPTR
  NULL RRSIG CERT MB DHCID X25 DNSKEY NINFO NSEC3 KX NSEC3PARAM AFSDB
  SMIMEA CDS CDNSKEY TALINK HIP SVCB ISDN SINK OPENPGPKEY NSEC HINFO APL A6
  HHIT DNAME TLSA BRID ZONEMD MG CSYNC NSAP-PTR HTTPS L64 GID TSIG EUI64
  NID MAILB UNECE RKEY SPF L32 DSYNC TKEY URI WALLET EUI48 ANY SSHFP CAA
  UNSPEC MAILA AMTRELAY CLA TA ISO RESINFO UINFO AVC DOA IPN UID LP DLV
  AXFR IXFR` — dengan kode IANA terverifikasi. 12 QType direkomendasikan
  (TXT/MX/dll.), 28 memakai encoder RDATA spesifik, 48 mode raw, dan 9 tipe
  khusus (AXFR/IXFR/ANY/dll.) dibalas sebagai frame generik. Detail &
  batasan per tier: [PROTOCOL.md](PROTOCOL.md).
- **Panel web** (`https://DOMAIN/panel/`): dashboard, buat/blokir/perpanjang/
  rotasi/hapus akun SSH, salin konfigurasi, pengaturan QType yang diizinkan
  + QType default (langsung me-restart tunnel), admin & reseller dengan
  jatah akun, audit log.
- **APK Android** (`android/`, Kotlin): server/domain/QType/port lokal bisa
  dipilih, log langsung, salin config & perintah SSH. Client desktop Go
  (`ftssh-client`) memakai protokol yang sama untuk PC/Linux/termux.
- Tanpa dependensi lisensi/eksternal wajib: server & client dalam satu
  binary Go (stdlib saja), panel Python stdlib saja.

## Kebutuhan

- Ubuntu 22.04+ / Debian 12+, x86_64 atau arm64, akses root, systemd
- Port terbuka: **TCP 22** (SSH), **TCP 443** (panel), **UDP 53** (tunnel)
- Domain dengan record berikut, **DNS only / tanpa proxy** (Cloudflare
  proxy wajib mati agar delegasi NS berfungsi):

| Tipe | Nama | Isi |
|---|---|---|
| A | `vpn.contoh.com` | IP VPS |
| NS | `ns-vpn.contoh.com` | `vpn.contoh.com` |

## Instal

```bash
curl -fsSL https://github.com/bangbung2/ftssh-slowdns/releases/latest/download/install.sh -o install.sh
bash install.sh --domain vpn.contoh.com --ns ns-vpn.contoh.com --ssh-port 22 --qtype TXT
```

Opsi lain: `--admin`, `--panel-port`, `--letsencrypt` (panel memakai
sertifikat Let's Encrypt asli; tanpa opsi ini panel memakai sertifikat
buatan sendiri untuk nama domain Anda). Di akhir muncul URL panel dan
password admin (sekali saja). Menjalankan installer lagi = update, akun
dan login panel tetap.

Dari source lokal (tanpa GitHub):

```bash
scripts/build-release.sh        # menghasilkan release/ (binary amd64+arm64)
bash release/install.sh --domain … --ns …
```

## Pemakaian

Desktop/client CLI:

```bash
ftssh-client -server IP_VPS:53 -domain ns-vpn.contoh.com -qtype TXT -listen 127.0.0.1:2222
ssh -N -D 1080 -p 2222 USERNAME@127.0.0.1     # SOCKS5 lewat tunnel
# atau: ssh -N -p 2222 USERNAME@127.0.0.1     # tunnel mentah untuk aplikasi lain
ftssh-client -list-qtypes                    # katalog 97 QType
```

Android (sejak 1.1.0): bangun APK (lihat Pengembangan), isi field
**DNS Resolver Tunnel** (`IP_VPS:53`), domain NS, dan **Token Tunnel** dari
panel. Pilih mode:

- **VPN Langsung** (bawaan): semua aplikasi HP lewat tunnel — tidak perlu
  aplikasi SSH lain. Izinkan VPN saat diminta sistem. Kolom "DNS di dalam
  VPN" mengatur resolver untuk aplikasi (bawaan `1.1.1.1`).
- **SSH Forward**: tunnel membuka `127.0.0.1:2222`; arahkan aplikasi SSH
  (JuiceSSH/ConnectBot/Termux) ke sana seperti sebelumnya.

Server mode `ssh|vpn|both` diatur di installer (`--mode both`, bawaan) dan
token bisa dirotasi dari panel atau `ftssh token rotasi`.

## Perintah

```
ftssh status | restart | log
ftssh password [NAMA]      buat/reset password admin panel
ftssh qtypes               daftar 97 QType
ftssh qtype MX             set QType default (TXT/MX/NULL/…)
ftssh cert                 ambil sertifikat Let's Encrypt panel
ftssh backup [FILE]        backup database akun
ftssh restore FILE         pulihkan database akun
ftssh uninstall            hapus dari server (akun SSH Linux dibiarkan)
```

## Pengembangan

```bash
go test ./...                                  # codec 97 QType + integrasi tunnel
python3 -B -m unittest discover -s tests       # panel (17 test)
node --check panel/static/app.js
scripts/gen-qtypes.py                          # regenerasi katalog QType (qtypes.json, Go, APK)
scripts/build-release.sh                       # paket rilis VPS
```

APK debug: buka folder `android/` di Android Studio, atau dari CLI:

```bash
cd android && gradle wrapper --gradle-version 8.7 && ./gradlew assembleDebug
# APK: android/app/build/outputs/apk/debug/app-debug.apk
```

Workflow GitHub Actions `android-apk` juga membangun APK debug dari push
yang menyentuh `android/`.

## Yang perlu diketahui

- Akun SSH panel bersifat forward-only (shell nologin): login shell
  interaktif ditolak, tetapi `ssh -N`/`-D` dan mode payload aplikasi SSH
  bekerja normal. Admin VPS tetap bisa `usermod -s /bin/bash USER` manual
  bila ingin memberi shell.
- Password SSH akun tersimpan di database panel agar bisa ditampilkan
  ulang di fitur *Salin config*; jaga file `/etc/ftssh/ftssh.db` dan
  backup-nya seperti kredensial.
- Efektivitas QType langka/raw bergantung jalur: resolver rekursif publik
  banyak yang membuang tipe tidak umum. APK/client menunjuk langsung ke
  IP VPS:53, jadi selama ISP tidak memblokir UDP 53 ke IP tersebut semua
  tier bekerja; bila terblokir, coba QType yang direkomendasikan lewat
  resolver yang bisa dijangkau.
- Tunnel DNS throughput-nya terbatas (wajar untuk DNS). Ini jalur
  alternatif, bukan VPN broadband. Protokol, batasan, dan catatan keamanan
  lengkap: [PROTOCOL.md](PROTOCOL.md).

Lisensi: MIT — lihat [LICENSE](LICENSE).
