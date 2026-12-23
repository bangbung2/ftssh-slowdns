// ftssh-server: tunnel SlowDNS (UDP 53) -> TCP lokal 127.0.0.1:22 (OpenSSH).
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"ftssh/internal/qtype"
	"ftssh/internal/server"
)

func main() {
	var (
		listen     = flag.String("listen", "0.0.0.0:53", "alamat listen UDP")
		domain     = flag.String("domain", "", "domain NS tunnel (wajib), mis. ns-ft98.1bin.ccwu.cc")
		target     = flag.String("target", "127.0.0.1:22", "tujuan TCP lokal (bawaan SSH port 22)")
		allowed    = flag.String("allowed-qtypes", "", "daftar QType yang diterima, pisah koma (kosong=recommended)")
		statusFile = flag.String("status-file", "", "path file status JSON untuk panel")
		modes      = flag.String("modes", "ssh", "mode sesi: ssh | vpn | both")
		tunToken   = flag.String("tun-token", "", "token tunnel wajib (kosong = tanpa token)")
		tunName    = flag.String("tun-name", "fttun0", "nama perangkat TUN untuk mode vpn")
	)
	flag.Parse()
	if *domain == "" {
		fmt.Fprintln(os.Stderr, "-domain wajib diisi")
		flag.Usage()
		os.Exit(2)
	}
	var codes []uint16
	if strings.TrimSpace(*allowed) != "" {
		codes = qtype.ParseList(*allowed)
		if len(codes) == 0 {
			fmt.Fprintln(os.Stderr, "tidak ada QType valid pada -allowed-qtypes")
			os.Exit(2)
		}
	}
	switch *modes {
	case "ssh", "vpn", "both":
	default:
		fmt.Fprintln(os.Stderr, "-modes harus ssh, vpn, atau both")
		os.Exit(2)
	}
	srv := server.New(server.Config{
		Listen: *listen, Domain: *domain, Target: *target,
		Allowed: codes, StatusFile: *statusFile,
		Modes: *modes, TunnelToken: *tunToken, TunName: *tunName,
	})
	done := make(chan os.Signal, 2)
	signal.Notify(done, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-done
		srv.Close()
	}()
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "ftssh-server:", err)
		os.Exit(1)
	}
}
