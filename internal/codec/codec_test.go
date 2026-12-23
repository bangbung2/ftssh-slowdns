package codec_test

import (
	"bytes"
	"fmt"
	"testing"

	"ftssh/internal/codec"
	"ftssh/internal/dnsmsg"
	"ftssh/internal/qtype"
)

const testDomain = "ns-ft98.1bin.ccwu.cc"

// Semua 97 QType di katalog harus bisa encode->decode tanpa kehilangan data,
// termasuk pada ukuran frame maksimumnya (dan paketnya muat < 512 byte).
func TestRoundTripAllQTypes(t *testing.T) {
	for _, info := range qtype.All() {
		info := info
		t.Run(info.Name, func(t *testing.T) {
			for _, dataLen := range []int{0, 1, 31, 40} {
				data := make([]byte, dataLen)
				for i := range data {
					data[i] = byte(i*7 + 3)
				}
				fr := codec.Frame{Seq: 7, Ack: 3, Flags: 0, Data: data}
				raw := codec.EncodeFrame(fr)
				rdatas, err := codec.EncodeRData(info.Code, raw, testDomain)
				if err != nil {
					t.Fatalf("encode: %v", err)
				}
				back, err := codec.DecodeRData(info.Code, rdatas, testDomain)
				if err != nil {
					t.Fatalf("decode: %v", err)
				}
				got, err := codec.DecodeFrame(back)
				if err != nil {
					t.Fatalf("decode frame: %v", err)
				}
				if got.Seq != 7 || got.Ack != 3 || !bytes.Equal(got.Data, data) {
					t.Fatalf("len=%d hasil beda: %+v", dataLen, got)
				}
			}
			// Ukuran maksimum: packet yang dibangun server harus <= 1232 byte
			// (client mengirim EDNS 4096; 1232 batas aman untuk resolver umum).
			maxData := codec.Capacity(info.Code) - 12
			if maxData < 0 {
				maxData = 0
			}
			fr := codec.Frame{Seq: 9, Ack: 9, Data: bytes.Repeat([]byte("x"), maxData)}
			rdatas, err := codec.EncodeRData(info.Code, codec.EncodeFrame(fr), testDomain)
			if err != nil {
				t.Fatalf("encode maks: %v", err)
			}
			qname := fmt.Sprintf("x.abcd1234.1.0.0.%s", testDomain)
			ans := make([]dnsmsg.RR, 0, len(rdatas))
			for _, rd := range rdatas {
				ans = append(ans, dnsmsg.RR{Name: qname, Type: info.Code, TTL: 60, RData: rd})
			}
			pkt := dnsmsg.Build(0x1234, 0x8580,
				[]dnsmsg.Question{{Name: qname, Type: info.Code, Class: 1}}, ans)
			if len(pkt) > 1232 {
				t.Fatalf("paket maksimum %d byte > 1232 (qtype %s)", len(pkt), info.Name)
			}
			// Dan tetap round-trip pada ukuran maks.
			back, err := codec.DecodeRData(info.Code, rdatas, testDomain)
			if err != nil {
				t.Fatalf("decode maks: %v", err)
			}
			got, err := codec.DecodeFrame(back)
			if err != nil || !bytes.Equal(got.Data, fr.Data) {
				t.Fatalf("round-trip maks gagal: err=%v sama=%v", err, bytes.Equal(got.Data, fr.Data))
			}
		})
	}
}

func TestKatalogQType(t *testing.T) {
	all := qtype.All()
	if len(all) != 97 {
		t.Fatalf("katalog harus 97 QType, dapat %d", len(all))
	}
	seen := map[uint16]string{}
	for _, it := range all {
		if prev, dup := seen[it.Code]; dup {
			t.Fatalf("kode %d ganda: %s dan %s", it.Code, prev, it.Name)
		}
		seen[it.Code] = it.Name
	}
	if got := qtype.Code("txt"); got != 16 {
		t.Fatalf("Code(txt)=%d", got)
	}
	if got := qtype.Code("TIDAKADA"); got != 16 {
		t.Fatalf("fallback harus TXT(16), dapat %d", got)
	}
	if got := len(qtype.Recommended()); got != 12 {
		t.Fatalf("recommended harus 12, dapat %d", got)
	}
}
