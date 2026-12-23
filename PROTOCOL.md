# Protokol tunnel FT SSH SlowDNS

Protokol orisinal proyek ini (server Go, client desktop Go, dan APK Android
mengimplementasikan spesifikasi yang sama). Protokol ini **tidak kompatibel**
dengan transport DNSTT bawaan Xray/Yawning maupun aplikasi SlowDNS pihak
ketiga — client dan server harus dari repo ini. Pola jaringannya mengikuti
pola SlowDNS/DNSTT umum: domain NS didelegasikan ke VPS, client mengirim
query DNS langsung ke `IP_VPS:53`, dan stream TCP diteruskan ke layanan
lokal (bawaan: OpenSSH di `127.0.0.1:22`).

## Query (client → server)

Nama query (semua huruf kecil):

```
<data-labels...>.<sid>.<seq>.<ack>.<cmd>.<domain-ns>
```

| Bagian | Isi |
|---|---|
| `data-labels` | Data upstream, base32hex (tanpa padding), dipecah menjadi label ≤48 char. Query poll/tanpa data memakai label tunggal `x`. Satu query membawa maks. 90 byte data. |
| `sid` | ID sesi, 8 digit hex acak per koneksi TCP lokal. |
| `seq` | Nomor urut chunk upstream yang dibawa query ini (chunks diberi nomor mulai 1; poll mengulang nomor terakhir yang sudah di-ACK). |
| `ack` | Nomor chunk downstream (`seq` jawaban) tertinggi yang sudah diterima client secara berurutan. |
| `cmd` | `0`=data/poll, `1`=SYN (buka sesi SSH), `2`=FIN (sisi client EOF), `3`=RST (tutup sesi), `5`=SYN VPN (buka sesi VPN; jawaban membawa IP virtual sesi 4 byte pada data frame). |
| `sid` | Label sesi `sid` atau `sid-token` (token tunnel dari panel, bila server memintanya). Server menolak sesi yang tokennya tidak cocok. |
| `domain-ns` | Domain NS tunnel, mis. `ns-ft98.1bin.ccwu.cc`. |

Kelas selalu `IN`, QType = pilihan pengguna (fitur pilihan QType). Query
menyertakan satu OPT (EDNS, UDP size 4096). Mode kirimnya *stop-and-wait*:
satu chunk upstream yang belum di-ACK tidak ditumpuk chunk baru — pola yang
sama seperti dipakai tunnel DNS interaktif lain, throughput-nya memang
terbatas dan itu wajar untuk jalur DNS.

## Jawaban (server → client): frame

Setiap jawaban adalah satu *frame* biner:

```
seqDown (4 byte, BE) | ackUp (4 byte, BE) | flags (1) | reserved (1) | lenData (2, BE) | data
```

- `seqDown`: nomor urut chunk downstream. `0` berarti tidak ada data
  (murni poll/ACK). Server mengirim ulang chunk yang belum di-ACK client,
  jadi kehilangan paket tertangani oleh pengiriman ulang alami.
- `ackUp`: chunk upstream tertinggi yang sudah diterima server berurutan.
- `flags`: bit 0 (`1`) = EOF (stream target sudah ditutup), bit 1 (`2`) =
  RST (sesi tidak dikenal/gagal dial).

Frame disisipkan ke RDATA sesuai QType yang diminta — lihat katalog di
`qtypes.json` (97 QType):

- **Tier `recommended`** (12): `A SOA NS CNAME MX TXT AAAA SRV PTR NULL
  SVCB HTTPS` — encoder spesifik sekaligus paling lazim dilewatkan resolver.
- **Tier `specific`** (28): encoder memakai wire format RDATA aslinya
  (mis. SSHFP/TLSA/DS/DNSKEY/CAA/CERT/IPSECKEY/URI dengan prefix tetapnya,
  tipe berbasis nama dengan nama domain `d.<base32hex-frame>.<domain>`,
  SOA/MINFO/RP/SRV/NAPTR/SVCB/HTTPS/MX/KX/RT/AFSDB sesuai strukturnya,
  HINFO sebagai dua character-string, SPF/AVC/RESINFO seperti TXT).
- **Tier `raw`** (48): RDATA = frame apa adanya. Berfungsi penuh bila
  client menunjuk resolver langsung ke IP server (mode normal SlowDNS);
  resolver rekursif publik dapat menormalisasi/membuang tipe langka.
- **Tier `special`** (9): AXFR/IXFR/ANY/TSIG/TKEY/MAILB/MAILA/TA/DLV —
  tetap bisa dipilih; server membalas frame tunnel generik, **bukan**
  menjalankan transfer zona atau semantik khusus tipe tersebut.

Ukuran frame dibatasi per QType (A: 64 B = 16 RR, AAAA: 128 B = 8 RR,
berbasis nama: 90 B, TXT-like: 200 B, lainnya: 200 B) supaya paket jawaban
tetap di bawah 512 byte untuk kompatibilitas resolver klasik. Semua
pemadatan dilewati lewat field `lenData` pada frame.

Query ke apex domain NS itu sendiri (`QType NS/SOA`) dibalas sebagai
diagnostik DNS biasa; query di luar domain tunnel dijawab REFUSED, dan
QType yang tidak termasuk daftar izin server (`allowed_qtypes` di panel)
juga REFUSED.

## Sesi

1. Client mengirim SYN (`seq=0`). Server dial TCP ke target lokal
   (`127.0.0.1:22`) — gagal dial berarti jawaban ber-flag RST.
2. Data mengalir dua arah dengan ACK kumulatif seperti di atas. Server
   hanya menulis chunk upstream yang nomornya tepat berikutnya
   (`inLast+1`); duplikat diabaikan, celah ditolak (client stop-and-wait
   tidak pernah meloncat).
3. FIN dari client menutup koneksi TCP server ke target; server tetap
   mengirim data downstream yang tersisa sampai EOF, lalu client mengirim
   RST untuk membersihkan sesi. Sesi idle >180 detik dibersihkan server.
4. Batas maks. 128 sesi bersamaan (konfigurasi server).

## Batasan & keamanan yang disengaja

- Tunnel DNS **tidak terautentikasi** dan traffic-nya tidak terenkripsi/DNS
  terlihat jelas. Perlindungannya adalah SSH di ujungnya: server hanya
  meneruskan ke `127.0.0.1:22`, jadi tanpa kredensial SSH tidak ada yang
  bisa dicapai lewat tunnel ini. Jangan pernah mengarahkan target tunnel
  ke layanan internal lain di VPS.
- Akun SSH dari panel adalah akun forward-only (shell `/usr/sbin/nologin`):
  cocok untuk `ssh -N`/`ssh -D` dan aplikasi tunnel, shell interaktif
  ditolak. Password akun tersimpan di database panel (`/etc/ftssh`,
  mode 0600) agar panel bisa menampilkan kembali konfigurasi akun —
  perlakukan file backup database sebagai rahasia.
- Client desktop/APK melayani **satu koneksi TCP lokal pada satu waktu**
  per proses tunnel (dua arah bergantian dalam satu sesi DNS). Untuk
  banyak koneksi, jalankan beberapa proses client dengan port lokal
  berbeda, atau pakai satu sesi SSH `-D` dari satu client.
- Throughput dibatasi DNS (puluhan–ratusan KB/detik tergantung RTT dan
  QType) — ini jalur alternatif saat jalur TCP biasa diblokir, bukan
  pengganti VPN broadband.
