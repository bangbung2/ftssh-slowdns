// Package codec mengubah satu frame tunnel (header 12 byte + data)
// menjadi RDATA sesuai QType yang dipilih pengguna, dan sebaliknya.
//
// Tipe "specific" memakai wire format RDATA aslinya (mis. alamat A/AAAA
// dipecah ke banyak RR, frame disisipkan sebagai nama domain ter-encode
// base32hex untuk tipe berbasis nama, dsb). Tipe lain memakai mode raw:
// RDATA = frame apa adanya. Mode raw berfungsi penuh bila client menunjuk
// resolver langsung ke server tunnel (cara SlowDNS bekerja); resolver
// rekursif publik bisa saja menormalisasi/membuang tipe langka.
package codec

import (
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"ftssh/internal/dnsmsg"
	"ftssh/internal/qtype"
)

// Bendera frame.
const (
	FlagEOF = 1 << iota // server: stream target sudah EOF / ditutup
	FlagRST             // sesi tidak dikenal / gagal
)

// Flag client->server (di label meta query, bukan di frame).
const (
	CmdData   = 0
	CmdSYN    = 1 // sesi SSH (stream TCP ke 127.0.0.1:22)
	CmdFIN    = 2
	CmdRST    = 3
	CmdSYNVPN = 5 // sesi VPN (stream paket IP via TUN di server)
)

// Frame adalah satuan data tunnel dalam satu jawaban DNS.
type Frame struct {
	Seq   uint32 // nomor urut chunk server->client (0 = tidak ada data)
	Ack   uint32 // nomor urut upstream client->server tertinggi yang diterima
	Flags byte
	Data  []byte
}

const headerLen = 12

var b32 = base32.HexEncoding.WithPadding(base32.NoPadding)

// EncodeFrame menyusun frame menjadi byte.
func EncodeFrame(f Frame) []byte {
	out := make([]byte, headerLen, headerLen+len(f.Data))
	binary.BigEndian.PutUint32(out[0:4], f.Seq)
	binary.BigEndian.PutUint32(out[4:8], f.Ack)
	out[8] = f.Flags
	binary.BigEndian.PutUint16(out[10:12], uint16(len(f.Data)))
	return append(out, f.Data...)
}

// DecodeFrame mengurai frame; kelebihan byte (padding tipe A/AAAA)
// dibuang berdasarkan field panjang data.
func DecodeFrame(b []byte) (Frame, error) {
	if len(b) < headerLen {
		return Frame{}, errors.New("frame terlalu pendek")
	}
	n := int(binary.BigEndian.Uint16(b[10:12]))
	if len(b) < headerLen+n {
		return Frame{}, errors.New("frame terpotong")
	}
	return Frame{
		Seq:   binary.BigEndian.Uint32(b[0:4]),
		Ack:   binary.BigEndian.Uint32(b[4:8]),
		Flags: b[8],
		Data:  append([]byte(nil), b[headerLen:headerLen+n]...),
	}, nil
}

// Capacity adalah ukuran frame maksimum (byte, termasuk header 12 byte)
// untuk satu jawaban QType tertentu. Disesuaikan agar paket jawaban
// tetap < 512 byte untuk kompatibilitas resolver klasik.
func Capacity(code uint16) int {
	// Kapasitas frame maksimum per jawaban. Diperbesar dari rancangan awal
	// (200 byte) agar downstream tidak terlalu lambat: client selalu
	// mengirim EDNS OPT 4096, tetapi total paket jawaban tetap dijaga
	// <= ~1232 byte (batas aman yang umum dihormati resolver) lewat
	// nilai-nilai di bawah. Tipe berbasis nama domain tetap kecil karena
	// batas panjang nama DNS 253 karakter.
	switch code {
	case dnsmsg.TypeA:
		return 124 // 31 RR x 4 byte
	case dnsmsg.TypeAAAA:
		return 256 // 16 RR x 16 byte
	case dnsmsg.TypeTXT, 99, 258, 261: // TXT SPF AVC RESINFO
		return 900
	case dnsmsg.TypeCNAME, dnsmsg.TypeNS, dnsmsg.TypePTR, 39, 7, 8, 9, 3, 4, 14, 17, 15, 36, 21, 18, 33, 35, 64, 65:
		return 90 // berbasis nama domain (base32 mengembang)
	case dnsmsg.TypeSOA:
		return 90
	case 13: // HINFO (dua char-string maks 255)
		return 500
	case 257: // CAA
		return 210
	default:
		return 900
	}
}

// domainTypes adalah tipe yang RDATA-nya satu nama domain ter-encode frame.
var domainTypes = map[uint16]bool{
	dnsmsg.TypeCNAME: true, dnsmsg.TypeNS: true, dnsmsg.TypePTR: true,
	39: true, 7: true, 8: true, 9: true, 3: true, 4: true,
}

// EncodeDomainFrame mengubah frame menjadi nama domain:
// d.<label base32hex 32 char>...<domain>
func EncodeDomainFrame(frame []byte, domain string) string {
	enc := strings.ToLower(b32.EncodeToString(frame))
	labels := []string{"d"}
	for len(enc) > 32 {
		labels = append(labels, enc[:32])
		enc = enc[32:]
	}
	if enc != "" {
		labels = append(labels, enc)
	}
	labels = append(labels, dnsmsg.SplitLabels(domain)...)
	return dnsmsg.JoinLabels(labels)
}

// DecodeDomainFrame membalik EncodeDomainFrame.
func DecodeDomainFrame(name, domain string) ([]byte, error) {
	labels := dnsmsg.SplitLabels(name)
	suf := dnsmsg.SplitLabels(domain)
	if len(labels) <= len(suf)+1 {
		return nil, errors.New("nama domain frame terlalu pendek")
	}
	body := labels[:len(labels)-len(suf)]
	if body[0] != "d" {
		return nil, errors.New("penanda nama domain frame hilang")
	}
	joined := strings.ToUpper(strings.Join(body[1:], ""))
	raw, err := b32.DecodeString(joined)
	if err != nil {
		return nil, fmt.Errorf("base32hex tidak valid: %w", err)
	}
	return raw, nil
}

func u16(b []byte, v uint16) []byte { return dnsmsg.AppendU16(b, v) }

func charStrings(data []byte, max int) []byte {
	if len(data) == 0 {
		return []byte{0}
	}
	var out []byte
	for len(data) > 0 {
		n := max
		if len(data) < n {
			n = len(data)
		}
		out = append(out, byte(n))
		out = append(out, data[:n]...)
		data = data[n:]
	}
	return out
}

func readCharStrings(b []byte) ([]byte, error) {
	var out []byte
	for len(b) > 0 {
		n := int(b[0])
		b = b[1:]
		if len(b) < n {
			return nil, errors.New("character-string terpotong")
		}
		out = append(out, b[:n]...)
		b = b[n:]
	}
	return out, nil
}

func nameWire(name string) []byte { return dnsmsg.EncodeName(name) }

// prefixLen adalah panjang field tetap sebelum frame pada tipe biner spesifik.
func prefixLen(code uint16) int {
	switch code {
	case 44: // SSHFP: alg + fp type
		return 2
	case 52, 53: // TLSA, SMIMEA: usage+selector+matching
		return 3
	case 43, 59: // DS, CDS: keytag+alg+digesttype
		return 4
	case 48, 60: // DNSKEY, CDNSKEY: flags+protocol+alg
		return 4
	case 37: // CERT: format(2)+keytag(2)+alg(1)
		return 5
	case 45: // IPSECKEY: precedence+gwtype+alg
		return 3
	case 256: // URI: priority+weight
		return 4
	default:
		return 0
	}
}

func prefix(code uint16) []byte {
	switch code {
	case 44:
		return []byte{2, 2}
	case 52, 53:
		return []byte{3, 1, 1}
	case 43, 59:
		return []byte{0x30, 0x39, 8, 2}
	case 48, 60:
		return []byte{0x01, 0x01, 3, 8}
	case 37:
		return []byte{0, 1, 0x30, 0x39, 8}
	case 45:
		return []byte{10, 0, 2}
	case 256:
		return u16(u16(nil, 10), 1)
	default:
		return nil
	}
}

// EncodeRData mengubah frame menjadi daftar RDATA (beberapa untuk A/AAAA).
func EncodeRData(code uint16, frame []byte, domain string) ([][]byte, error) {
	switch code {
	case dnsmsg.TypeA:
		var out [][]byte
		for i := 0; i < len(frame); i += 4 {
			rec := make([]byte, 4)
			copy(rec, frame[i:])
			out = append(out, rec)
		}
		if len(out) == 0 {
			out = append(out, []byte{0, 0, 0, 0})
		}
		return out, nil
	case dnsmsg.TypeAAAA:
		var out [][]byte
		for i := 0; i < len(frame); i += 16 {
			rec := make([]byte, 16)
			copy(rec, frame[i:])
			out = append(out, rec)
		}
		if len(out) == 0 {
			out = append(out, make([]byte, 16))
		}
		return out, nil
	case dnsmsg.TypeTXT, 99, 258, 261: // TXT, SPF, AVC, RESINFO
		return [][]byte{charStrings(frame, 255)}, nil
	case 13: // HINFO: cpu + os sebagai dua character-string
		half := (len(frame) + 1) / 2
		out := []byte{byte(half)}
		out = append(out, frame[:half]...)
		out = append(out, byte(len(frame)-half))
		out = append(out, frame[half:]...)
		return [][]byte{out}, nil
	case dnsmsg.TypeSOA:
		out := nameWire(EncodeDomainFrame(frame, domain))
		out = append(out, nameWire("hostmaster."+domain)...)
		for _, v := range []uint32{seqOf(frame), 7200, 600, 1209600, 60} {
			out = dnsmsg.AppendU32(out, v)
		}
		return [][]byte{out}, nil
	case 14, 17: // MINFO, RP: dua nama (frame, hostmaster)
		out := nameWire(EncodeDomainFrame(frame, domain))
		out = append(out, nameWire("hostmaster."+domain)...)
		return [][]byte{out}, nil
	case 15, 36, 21, 18: // MX, KX, RT, AFSDB: preference + nama
		out := u16(nil, 10)
		out = append(out, nameWire(EncodeDomainFrame(frame, domain))...)
		return [][]byte{out}, nil
	case dnsmsg.TypeSRV:
		out := u16(nil, 10)
		out = u16(out, 5)
		out = u16(out, 22)
		out = append(out, nameWire(EncodeDomainFrame(frame, domain))...)
		return [][]byte{out}, nil
	case 35: // NAPTR
		out := u16(u16(nil, 10), 20)
		out = append(out, charStrings([]byte("s"), 255)...)
		out = append(out, 0)
		out = append(out, 0)
		out = append(out, nameWire(EncodeDomainFrame(frame, domain))...)
		return [][]byte{out}, nil
	case 64, 65: // SVCB, HTTPS: priority + target
		out := u16(nil, 1)
		out = append(out, nameWire(EncodeDomainFrame(frame, domain))...)
		return [][]byte{out}, nil
	case 257: // CAA: flags + tag "issue" + value
		out := []byte{0, 5}
		out = append(out, "issue"...)
		out = append(out, frame...)
		return [][]byte{out}, nil
	default:
		if domainTypes[code] {
			return [][]byte{nameWire(EncodeDomainFrame(frame, domain))}, nil
		}
		if p := prefix(code); p != nil {
			return [][]byte{append(append([]byte(nil), p...), frame...)}, nil
		}
		if qtype.Name(code) == "" {
			// Kode di luar katalog: tetap layani sebagai raw agar QType
			// pilihan pengguna tidak pernah "menggantung".
			return [][]byte{frame}, nil
		}
		// Mode raw (48 tipe katalog): RDATA = frame.
		return [][]byte{frame}, nil
	}
}

func seqOf(frame []byte) uint32 {
	if len(frame) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(frame)
}

// DecodeRData membalik EncodeRData. rdata adalah gabungan RDATA semua RR
// jawaban (satu per satu) dalam urutan kawat.
func DecodeRData(code uint16, rdata [][]byte, domain string) ([]byte, error) {
	concat := func() []byte {
		var out []byte
		for _, r := range rdata {
			out = append(out, r...)
		}
		return out
	}
	decodeNameAt := func(b []byte, off int) (string, error) {
		// Nama di dalam RDATA tidak memakai pointer keluar RDATA dalam
		// implementasi ini; decode dari irisan b saja.
		name, _, err := dnsmsg.DecodeName(b, off)
		return name, err
	}
	switch code {
	case dnsmsg.TypeA, dnsmsg.TypeAAAA:
		return concat(), nil
	case dnsmsg.TypeTXT, 99, 258, 261:
		if len(rdata) == 0 {
			return nil, errors.New("tidak ada jawaban TXT")
		}
		return readCharStrings(concat())
	case 13:
		if len(rdata) == 0 {
			return nil, errors.New("tidak ada jawaban HINFO")
		}
		return readCharStrings(rdata[0])
	case dnsmsg.TypeSOA, 14, 17:
		if len(rdata) == 0 {
			return nil, errors.New("tidak ada jawaban")
		}
		name, err := decodeNameAt(rdata[0], 0)
		if err != nil {
			return nil, err
		}
		return DecodeDomainFrame(name, domain)
	case 15, 36, 21, 18:
		if len(rdata) == 0 || len(rdata[0]) < 2 {
			return nil, errors.New("jawaban MX-like terpotong")
		}
		name, err := decodeNameAt(rdata[0], 2)
		if err != nil {
			return nil, err
		}
		return DecodeDomainFrame(name, domain)
	case dnsmsg.TypeSRV:
		if len(rdata) == 0 || len(rdata[0]) < 6 {
			return nil, errors.New("jawaban SRV terpotong")
		}
		name, err := decodeNameAt(rdata[0], 6)
		if err != nil {
			return nil, err
		}
		return DecodeDomainFrame(name, domain)
	case 35:
		if len(rdata) == 0 {
			return nil, errors.New("jawaban NAPTR kosong")
		}
		b := rdata[0]
		off := 4
		for i := 0; i < 3; i++ {
			if off >= len(b) {
				return nil, errors.New("NAPTR terpotong")
			}
			off += 1 + int(b[off])
		}
		name, err := decodeNameAt(b, off)
		if err != nil {
			return nil, err
		}
		return DecodeDomainFrame(name, domain)
	case 64, 65:
		if len(rdata) == 0 || len(rdata[0]) < 2 {
			return nil, errors.New("jawaban SVCB terpotong")
		}
		name, err := decodeNameAt(rdata[0], 2)
		if err != nil {
			return nil, err
		}
		return DecodeDomainFrame(name, domain)
	case 257:
		if len(rdata) == 0 || len(rdata[0]) < 2 {
			return nil, errors.New("jawaban CAA terpotong")
		}
		tagLen := int(rdata[0][1])
		off := 2 + tagLen
		if off > len(rdata[0]) {
			return nil, errors.New("CAA terpotong")
		}
		return rdata[0][off:], nil
	default:
		if domainTypes[code] {
			if len(rdata) == 0 {
				return nil, errors.New("tidak ada jawaban nama")
			}
			name, err := decodeNameAt(rdata[0], 0)
			if err != nil {
				return nil, err
			}
			return DecodeDomainFrame(name, domain)
		}
		if p := prefixLen(code); p > 0 {
			b := concat()
			if len(b) < p {
				return nil, errors.New("jawaban biner terpotong")
			}
			return b[p:], nil
		}
		return concat(), nil
	}
}
