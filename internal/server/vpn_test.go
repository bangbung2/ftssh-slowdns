package server_test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"ftssh/internal/client"
	"ftssh/internal/qtype"
	"ftssh/internal/server"
)

// fakeTun meniru perangkat TUN: paket yang ditulis server ditangkap test,
// paket balasan disuntikkan test lewat channel out.
type fakeTun struct {
	in  chan []byte
	out chan []byte
}

func newFakeTun() *fakeTun {
	return &fakeTun{in: make(chan []byte, 16), out: make(chan []byte, 16)}
}

func (f *fakeTun) WritePacket(pkt []byte) error {
	f.in <- append([]byte(nil), pkt...)
	return nil
}

func (f *fakeTun) Packets() <-chan []byte { return f.out }

func startVPNServer(t *testing.T, tun *fakeTun, token string) string {
	t.Helper()
	udpAddr := freeUDPAddr(t)
	srv := server.New(server.Config{
		Listen: udpAddr, Domain: testDomain,
		Modes: "both", TunnelToken: token, TUN: tun,
		Allowed: qtype.ParseList("TXT,MX"), Logger: io.Discard,
	})
	go srv.ListenAndServe()
	t.Cleanup(srv.Close)
	time.Sleep(100 * time.Millisecond)
	return udpAddr
}

func fakeIPv4(src, dst, payload string) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], net.ParseIP(src).To4())
	copy(pkt[16:20], net.ParseIP(dst).To4())
	copy(pkt[20:], payload)
	return pkt
}

func runVPNClient(t *testing.T, udpAddr, token string) (in chan []byte, out chan []byte, assigned chan string, done chan error) {
	t.Helper()
	in = make(chan []byte, 16)
	out = make(chan []byte, 16)
	assigned = make(chan string, 1)
	cl := client.New(client.Config{
		Server: udpAddr, Domain: testDomain, QType: qtype.Code("TXT"),
		Mode: "vpn", Token: token,
		PacketIn: in, PacketOut: out,
		OnAssigned: func(ip string) { assigned <- ip },
		Timeout:    1500 * time.Millisecond, Retry: 4, Logger: io.Discard,
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done = make(chan error, 1)
	go func() { done <- cl.Run(ctx) }()
	return in, out, assigned, done
}

func TestVPNModeRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("dilewati pada -short")
	}
	tun := newFakeTun()
	udpAddr := startVPNServer(t, tun, "abc123token")
	in, out, assigned, _ := runVPNClient(t, udpAddr, "abc123token")

	var myIP string
	select {
	case myIP = <-assigned:
	case <-time.After(10 * time.Second):
		t.Fatal("tidak mendapat IP VPN dari server")
	}
	if myIP != "10.13.0.2" {
		t.Fatalf("IP sesi pertama harus 10.13.0.2, dapat %s", myIP)
	}

	pkt := fakeIPv4(myIP, "1.1.1.1", "hello-vpn")
	in <- pkt
	select {
	case got := <-tun.in:
		if string(got) != string(pkt) {
			t.Fatalf("paket di TUN beda:\n got %x\nwant %x", got, pkt)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("paket client tidak sampai ke TUN server")
	}

	reply := fakeIPv4("1.1.1.1", myIP, "reply-vpn")
	tun.out <- reply
	select {
	case got := <-out:
		if string(got) != string(reply) {
			t.Fatalf("paket balasan beda:\n got %x\nwant %x", got, reply)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("paket balasan tidak sampai ke client")
	}
}

func TestVPNModeWrongToken(t *testing.T) {
	if testing.Short() {
		t.Skip("dilewati pada -short")
	}
	tun := newFakeTun()
	udpAddr := startVPNServer(t, tun, "abc123token")
	_, _, assigned, done := runVPNClient(t, udpAddr, "salah-token")
	select {
	case ip := <-assigned:
		t.Fatalf("token salah tidak boleh mendapat IP, dapat %s", ip)
	case err := <-done:
		if err == nil {
			t.Fatal("client token salah harus error")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("client token salah menggantung")
	}
}

// TestLiveVPNMode menguji mode VPN terhadap server VPS asli (memakai TUN
// dan NAT server). Aktifkan dengan FTSSH_LIVE=1 dan variabel di bawah.
func TestLiveVPNMode(t *testing.T) {
	if os.Getenv("FTSSH_LIVE") == "" {
		t.Skip("set FTSSH_LIVE=1 untuk test live")
	}
	serverAddr := os.Getenv("FTSSH_LIVE_SERVER") // mis. 85.209.231.98:53
	domain := os.Getenv("FTSSH_LIVE_DOMAIN")     // mis. ns-ft98.1bin.ccwu.cc
	token := os.Getenv("FTSSH_LIVE_TOKEN")
	if serverAddr == "" || domain == "" {
		t.Fatal("FTSSH_LIVE_SERVER/FTSSH_LIVE_DOMAIN wajib")
	}
	in := make(chan []byte, 4)
	out := make(chan []byte, 4)
	assigned := make(chan string, 1)
	cl := client.New(client.Config{
		Server: serverAddr, Domain: domain, QType: qtype.Code("TXT"),
		Mode: "vpn", Token: token, PacketIn: in, PacketOut: out,
		OnAssigned: func(ip string) { assigned <- ip },
		Timeout:    4 * time.Second,
		Retry:      6,
		Logger:     os.Stderr,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- cl.Run(ctx) }()

	var myIP string
	select {
	case myIP = <-assigned:
	case err := <-done:
		t.Fatalf("client live gagal jalan: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("live: tidak mendapat IP VPN")
	}
	t.Logf("IP VPN live: %s", myIP)

	// DNS query example.com A ke 1.1.1.1 lewat TUN server.
	dns := []byte{0x42, 0x42, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, lab := range []string{"example", "com"} {
		dns = append(dns, byte(len(lab)))
		dns = append(dns, lab...)
	}
	dns = append(dns, 0, 0, 1, 0, 1)

	udpLen := 8 + len(dns)
	pkt := make([]byte, 20+udpLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], net.ParseIP(myIP).To4())
	copy(pkt[16:20], net.ParseIP("1.1.1.1").To4())
	// checksum header IP
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(sum))
	binary.BigEndian.PutUint16(pkt[20:22], 53210)
	binary.BigEndian.PutUint16(pkt[22:24], 53)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], dns)

	in <- pkt
	select {
	case got := <-out:
		if len(got) < 28 {
			t.Fatalf("paket balasan terlalu pendek (%d byte)", len(got))
		}
		ihl := int(got[0]&0x0F) * 4
		if len(got) < ihl+8+12 {
			t.Fatalf("paket balasan terpotong (%d byte)", len(got))
		}
		d := got[ihl+8:]
		an := binary.BigEndian.Uint16(d[6:8])
		t.Logf("balasan DNS: id=%x ancount=%d len=%d", binary.BigEndian.Uint16(d[0:2]), an, len(got))
		if binary.BigEndian.Uint16(d[0:2]) != 0x4242 || an == 0 {
			t.Fatalf("balasan DNS tidak valid (ancount=%d)", an)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("live: tidak ada balasan DNS lewat VPN")
	}
}
