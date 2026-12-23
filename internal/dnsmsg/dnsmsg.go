// Package dnsmsg membangun dan mengurai paket DNS secara mentah
// (hanya pustaka standar). Keduanya server dan client tunnel memakai
// paket ini supaya perilaku di kawat identik, termasuk untuk QType
// yang tidak didukung pustaka DNS umum.
package dnsmsg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	TypeA     = 1
	TypeNS    = 2
	TypeCNAME = 5
	TypeSOA   = 6
	TypePTR   = 12
	TypeMX    = 15
	TypeTXT   = 16
	TypeAAAA  = 28
	TypeSRV   = 33
	TypeOPT   = 41
	TypeANY   = 255
	TypeAXFR  = 252
	TypeIXFR  = 251

	ClassIN = 1

	FlagQR = 0x8000
	FlagAA = 0x0400
	FlagRD = 0x0100
	FlagRA = 0x0080
)

// Question adalah satu bagian pertanyaan DNS.
type Question struct {
	Name  string // tanpa titik akhir, huruf kecil
	Type  uint16
	Class uint16
}

// RR adalah satu record jawaban (RDATA mentah per tipe).
type RR struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	RData []byte
}

func normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// SplitLabels memecah nama menjadi label-labelnya.
func SplitLabels(name string) []string {
	name = normalize(name)
	if name == "" {
		return nil
	}
	return strings.Split(name, ".")
}

// JoinLabels menggabungkan label menjadi nama bertitik.
func JoinLabels(labels []string) string {
	return strings.Join(labels, ".")
}

// EncodeName mengubah nama bertitik menjadi bentuk wire tanpa kompresi.
func EncodeName(name string) []byte {
	name = normalize(name)
	if name == "" {
		return []byte{0}
	}
	var out []byte
	for _, lab := range strings.Split(name, ".") {
		if len(lab) > 63 {
			lab = lab[:63]
		}
		out = append(out, byte(len(lab)))
		out = append(out, lab...)
	}
	return append(out, 0)
}

// DecodeName mengurai nama wire di offset, mengikuti pointer kompresi.
// Mengembalikan nama bertitik dan offset tepat setelah nama di lokasi asal.
func DecodeName(msg []byte, off int) (string, int, error) {
	var labels []string
	next := -1
	jumped := 0
	for {
		if off >= len(msg) {
			return "", 0, errors.New("nama DNS terpotong")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			off++
			if next < 0 {
				next = off
			}
			return strings.Join(labels, "."), next, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errors.New("pointer DNS terpotong")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if next < 0 {
				next = off + 2
			}
			off = ptr
			jumped++
			if jumped > 16 {
				return "", 0, errors.New("pointer DNS berantai")
			}
		case l&0xC0 == 0:
			off++
			if off+l > len(msg) {
				return "", 0, errors.New("label DNS terpotong")
			}
			labels = append(labels, strings.ToLower(string(msg[off:off+l])))
			off += l
			if len(labels) > 128 {
				return "", 0, errors.New("nama DNS terlalu panjang")
			}
		default:
			return "", 0, fmt.Errorf("label DNS tidak valid (%d)", l)
		}
	}
}

// Message adalah paket DNS yang terurai.
type Message struct {
	ID        uint16
	Flags     uint16
	Questions []Question
	Answers   []RR
	// Bagian Authority/Additional tidak dipakai tunnel; diabaikan saat parse.
	ANCount int
}

// Parse mengurai paket DNS. Authority & Additional (mis. OPT/EDNS) dilewati.
func Parse(b []byte) (*Message, error) {
	if len(b) < 12 {
		return nil, errors.New("paket DNS kurang dari 12 byte")
	}
	m := &Message{
		ID:    binary.BigEndian.Uint16(b[0:2]),
		Flags: binary.BigEndian.Uint16(b[2:4]),
	}
	qd := int(binary.BigEndian.Uint16(b[4:6]))
	an := int(binary.BigEndian.Uint16(b[6:8]))
	ns := int(binary.BigEndian.Uint16(b[8:10]))
	ar := int(binary.BigEndian.Uint16(b[10:12]))
	m.ANCount = an
	off := 12
	for i := 0; i < qd; i++ {
		name, n, err := DecodeName(b, off)
		if err != nil {
			return nil, err
		}
		off = n
		if off+4 > len(b) {
			return nil, errors.New("question terpotong")
		}
		m.Questions = append(m.Questions, Question{
			Name:  name,
			Type:  binary.BigEndian.Uint16(b[off : off+2]),
			Class: binary.BigEndian.Uint16(b[off+2 : off+4]),
		})
		off += 4
	}
	readRRs := func(count int, keep bool) error {
		for i := 0; i < count; i++ {
			name, n, err := DecodeName(b, off)
			if err != nil {
				return err
			}
			off = n
			if off+10 > len(b) {
				return errors.New("RR terpotong")
			}
			rdlen := int(binary.BigEndian.Uint16(b[off+8 : off+10]))
			rr := RR{
				Name:  name,
				Type:  binary.BigEndian.Uint16(b[off : off+2]),
				Class: binary.BigEndian.Uint16(b[off+2 : off+4]),
				TTL:   binary.BigEndian.Uint32(b[off+4 : off+8]),
			}
			off += 10
			if off+rdlen > len(b) {
				return errors.New("RDATA terpotong")
			}
			if keep {
				rr.RData = append([]byte(nil), b[off:off+rdlen]...)
				m.Answers = append(m.Answers, rr)
			}
			off += rdlen
		}
		return nil
	}
	if err := readRRs(an, true); err != nil {
		return nil, err
	}
	if err := readRRs(ns, false); err != nil {
		return nil, err
	}
	if err := readRRs(ar, false); err != nil {
		return nil, err
	}
	return m, nil
}

// Build menyusun paket DNS. Nama pemilik jawaban ditulis sebagai pointer
// 0xC00C (mengacu ke question pertama) bila sama dengan question pertama;
// RDATA nama tidak dikompresi agar sederhana dan konsisten.
func Build(id, flags uint16, qs []Question, ans []RR) []byte {
	var out []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(qs)))
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(ans)))
	out = append(out, hdr...)
	for _, q := range qs {
		out = append(out, EncodeName(q.Name)...)
		var t [4]byte
		binary.BigEndian.PutUint16(t[0:2], q.Type)
		binary.BigEndian.PutUint16(t[2:4], q.Class)
		out = append(out, t[:]...)
	}
	for _, rr := range ans {
		if len(qs) > 0 && normalize(rr.Name) == normalize(qs[0].Name) {
			out = append(out, 0xC0, 0x0C)
		} else {
			out = append(out, EncodeName(rr.Name)...)
		}
		var t [10]byte
		binary.BigEndian.PutUint16(t[0:2], rr.Type)
		c := rr.Class
		if c == 0 {
			c = ClassIN
		}
		binary.BigEndian.PutUint16(t[2:4], c)
		binary.BigEndian.PutUint32(t[4:8], rr.TTL)
		binary.BigEndian.PutUint16(t[8:10], uint16(len(rr.RData)))
		out = append(out, t[:]...)
		out = append(out, rr.RData...)
	}
	return out
}

// AppendU16 menambahkan uint16 big-endian ke b.
func AppendU16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

// AppendU32 menambahkan uint32 big-endian ke b.
func AppendU32(b []byte, v uint32) []byte {
	return append(b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
