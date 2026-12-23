package server_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"ftssh/internal/client"
	"ftssh/internal/qtype"
	"ftssh/internal/server"
)

const testDomain = "ns-ft98.example.ccwu.cc"
const banner = "SSH-2.0-FakeSSH_1.0\r\n"

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func freeUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().String()
}

// Target palsu meniru SSH server: kirim banner lalu echo semua byte.
func startFakeTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.WriteString(c, banner)
				io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func dialRetry(addr string, timeout time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if err == nil {
			return conn, nil
		}
		last = err
		time.Sleep(50 * time.Millisecond)
	}
	return nil, last
}

// Integrasi penuh: client -> DNS tunnel (UDP) -> server -> target "SSH".
// Dial setiap QType pilihan secara bergantian pada server yang sama.
func TestClientServerRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("dilewati pada -short")
	}
	target := startFakeTarget(t)
	udpAddr := freeUDPAddr(t)
	names := []string{"TXT", "MX", "A", "AAAA", "NULL", "CNAME", "SRV", "CAA", "SOA", "HTTPS", "SSHFP", "WKS"}
	allowed := qtype.ParseList(joinNames(names))
	srv := server.New(server.Config{
		Listen: udpAddr, Domain: testDomain, Target: target,
		Allowed: allowed, Logger: io.Discard,
	})
	go srv.ListenAndServe()
	defer srv.Close()
	time.Sleep(100 * time.Millisecond)

	for _, name := range names {
		name := name
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			localAddr := freeTCPAddr(t)
			cl := client.New(client.Config{
				Server: udpAddr, Domain: testDomain,
				QType: qtype.Code(name), Listen: localAddr,
				Timeout: 1500 * time.Millisecond, Retry: 4,
				Logger: io.Discard,
			})
			done := make(chan error, 1)
			go func() { done <- cl.Run(ctx) }()
			defer func() {
				cancel()
				cl.Close()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Log("client belum berhenti setelah cancel (dibiarkan)")
				}
			}()

			conn, err := dialRetry(localAddr, 5*time.Second)
			if err != nil {
				t.Fatalf("dial listener lokal: %v", err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(15 * time.Second))

			got := make([]byte, len(banner))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("baca banner via qtype %s: %v", name, err)
			}
			if string(got) != banner {
				t.Fatalf("banner beda: %q", got)
			}
			msg := []byte("hello tunnel via " + name)
			if _, err := conn.Write(msg); err != nil {
				t.Fatal(err)
			}
			echo := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, echo); err != nil {
				t.Fatalf("baca echo via qtype %s: %v", name, err)
			}
			if string(echo) != string(msg) {
				t.Fatalf("echo beda: %q != %q", echo, msg)
			}
		})
	}
}

func joinNames(names []string) string {
	out := ""
	for i, n := range names {
		if i > 0 {
			out += ","
		}
		out += n
	}
	return out
}
