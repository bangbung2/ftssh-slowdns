// ftssh-client (desktop): listener TCP lokal -> tunnel DNS -> SSH di VPS.
// Contoh: ftssh-client -server 85.209.231.98:53 -domain ns-ft98.1bin.ccwu.cc -qtype TXT -listen 127.0.0.1:2222
// lalu: ssh -p 2222 user@127.0.0.1
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"ftssh/internal/client"
	"ftssh/internal/qtype"
)

func main() {
	var (
		serverAddr = flag.String("server", "", "alamat resolver tunnel IP:53 (wajib)")
		domain     = flag.String("domain", "", "domain NS tunnel (wajib)")
		qtypeNameV = flag.String("qtype", "TXT", "QType untuk jawaban tunnel (fitur pilihan QType)")
		listen     = flag.String("listen", "127.0.0.1:2222", "listener TCP lokal")
		mode       = flag.String("mode", "ssh", "mode: ssh (forward lokal) | vpn (hanya APK/library)")
		token      = flag.String("token", "", "token tunnel dari panel (bila server memintanya)")
		list       = flag.Bool("list-qtypes", false, "tampilkan katalog QType lalu keluar")
	)
	flag.Parse()
	if *list {
		for _, it := range qtype.All() {
			fmt.Printf("%-12s %-6d %s\n", it.Name, it.Code, it.Tier)
		}
		return
	}
	if *serverAddr == "" || *domain == "" {
		fmt.Fprintln(os.Stderr, "-server dan -domain wajib diisi")
		flag.Usage()
		os.Exit(2)
	}
	info, ok := qtype.Lookup(*qtypeNameV)
	if !ok {
		fmt.Fprintf(os.Stderr, "QType tidak dikenal: %s (pakai -list-qtypes)\n", *qtypeNameV)
		os.Exit(2)
	}
	if *mode == "vpn" {
		fmt.Fprintln(os.Stderr, "client desktop belum menyediakan perangkat TUN; mode VPN dipakai lewat APK Android (atau library internal/client dengan PacketIn/PacketOut). Mode SSH tetap: -mode ssh")
		os.Exit(2)
	}
	if *mode != "ssh" {
		fmt.Fprintln(os.Stderr, "-mode harus ssh atau vpn")
		os.Exit(2)
	}
	c := client.New(client.Config{
		Server: *serverAddr, Domain: *domain,
		QType: info.Code, Listen: *listen, Mode: *mode, Token: *token,
	})
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "ftssh-client:", err)
		os.Exit(1)
	}
}
