// Package client adalah client tunnel desktop: ia membuka satu listener
// TCP lokal, lalu meneruskan stream TCP itu melalui DNS (protokol sama
// dengan server, lihat PROTOCOL.md) ke SSH server di VPS.
//
// Flow pemakaian: aplikasi SSH menjalankan `ssh -p 2222 user@127.0.0.1`
// (atau `ssh -D 1080 -p 2222 ...` untuk SOCKS) ke port lokal ini.
// client APK Android mengimplementasikan protokol yang persis sama.
package client

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"ftssh/internal/codec"
	"ftssh/internal/dnsmsg"
	"ftssh/internal/qtype"
)

var b32hex = base32.HexEncoding.WithPadding(base32.NoPadding)

// Config konfigurasi client.
type Config struct {
	Server string // DNS resolver tunnel, mis. "85.209.231.98:53"
	Domain string // domain NS, mis. ns-ft98.1bin.ccwu.cc
	QType  uint16 // QType pilihan (lihat katalog qtype)
	Listen string // listener TCP lokal (mode ssh), mis. 127.0.0.1:2222
	Mode   string // "ssh" (bawaan) | "vpn" (paket IP via PacketIn/PacketOut)
	Token  string // token tunnel dari panel (kosong = tanpa token)
	// Mode VPN: PacketIn memasok paket IP dari perangkat TUN lokal,
	// PacketOut menerima paket IP balasan untuk ditulis ke TUN lokal.
	// OnAssigned dipanggil dengan IP virtual sesi setelah SYN VPN.
	PacketIn   <-chan []byte
	PacketOut  chan<- []byte
	OnAssigned func(ip string)
	Timeout    time.Duration
	Retry      int
	Logger     io.Writer
}

// Client menjalankan listener lokal.
type Client struct {
	cfg    Config
	udp    *net.UDPConn
	ln     net.Listener
	mu     sync.Mutex
	closed bool
}

// New membuat client.
func New(cfg Config) *Client {
	if cfg.Timeout == 0 {
		cfg.Timeout = 4 * time.Second
	}
	if cfg.Retry == 0 {
		cfg.Retry = 5
	}
	if cfg.QType == 0 {
		cfg.QType = qtype.Code("TXT")
	}
	if cfg.Logger == nil {
		cfg.Logger = os.Stderr
	}
	return &Client{cfg: cfg}
}

func (c *Client) logf(format string, a ...any) {
	fmt.Fprintf(c.cfg.Logger, time.Now().Format(time.RFC3339)+" ftssh-client "+format+"\n", a...)
}

// ListenAddr melaporkan alamat listener aktual (berguna untuk tes).
func (c *Client) ListenAddr() net.Addr {
	if c.ln == nil {
		return nil
	}
	return c.ln.Addr()
}

// Close menghentikan client.
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	if c.ln != nil {
		c.ln.Close()
	}
	if c.udp != nil {
		c.udp.Close()
	}
}

// Run menerima koneksi TCP lokal satu per satu dan meneruskannya lewat tunnel.
func (c *Client) Run(ctx context.Context) error {
	ua, err := net.ResolveUDPAddr("udp", c.cfg.Server)
	if err != nil {
		return fmt.Errorf("resolve server %s: %w", c.cfg.Server, err)
	}
	udp, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		return err
	}
	c.udp = udp
	defer udp.Close()

	if c.cfg.Mode == "vpn" {
		if c.cfg.PacketIn == nil || c.cfg.PacketOut == nil {
			return fmt.Errorf("mode vpn butuh PacketIn/PacketOut (pakai APK, atau sediakan perangkat TUN lokal)")
		}
		c.logf("mode VPN -> tunnel DNS %s domain=%s qtype=%s",
			c.cfg.Server, c.cfg.Domain, qtypeName(c.cfg.QType))
		return c.handlePacketSession(ctx)
	}

	ln, err := net.Listen("tcp", c.cfg.Listen)
	if err != nil {
		return err
	}
	c.ln = ln
	defer ln.Close()
	go func() {
		<-ctx.Done()
		c.Close()
	}()
	c.logf("listen %s -> tunnel DNS %s domain=%s qtype=%s",
		c.cfg.Listen, c.cfg.Server, c.cfg.Domain, qtypeName(c.cfg.QType))
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
			}
			c.mu.Lock()
			closed := c.closed
			c.mu.Unlock()
			if closed {
				return nil
			}
			return err
		}
		if err := c.handleConn(ctx, conn); err != nil {
			c.logf("sesi berakhir: %v", err)
		}
	}
}

func qtypeName(code uint16) string {
	if n := qtype.Name(code); n != "" {
		return n
	}
	return strconv.Itoa(int(code))
}

func randomSID() string {
	var b [4]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type byteQueue struct {
	mu  sync.Mutex
	buf []byte
	eof bool
	err error
}

func (q *byteQueue) append(p []byte) {
	q.mu.Lock()
	q.buf = append(q.buf, p...)
	q.mu.Unlock()
}

func (q *byteQueue) peek(n int) []byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.buf) == 0 {
		return nil
	}
	if n > len(q.buf) {
		n = len(q.buf)
	}
	return append([]byte(nil), q.buf[:n]...)
}

func (q *byteQueue) shift(n int) {
	q.mu.Lock()
	if n > len(q.buf) {
		n = len(q.buf)
	}
	q.buf = q.buf[n:]
	q.mu.Unlock()
}

func (q *byteQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.buf)
}

func (q *byteQueue) isEOF() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.eof
}

func (q *byteQueue) setEOF(err error) {
	q.mu.Lock()
	q.eof = true
	q.err = err
	q.mu.Unlock()
}

const upstreamChunk = 90

func (c *Client) buildQuery(id uint16, sid string, seq, ack, cmd uint32, data []byte) []byte {
	var labels []string
	if len(data) == 0 {
		labels = append(labels, "x")
	} else {
		enc := strings.ToLower(b32hex.EncodeToString(data))
		for len(enc) > 48 {
			labels = append(labels, enc[:48])
			enc = enc[48:]
		}
		if enc != "" {
			labels = append(labels, enc)
		}
	}
	labels = append(labels, sid,
		strconv.FormatUint(uint64(seq), 10),
		strconv.FormatUint(uint64(ack), 10),
		strconv.FormatUint(uint64(cmd), 10))
	labels = append(labels, dnsmsg.SplitLabels(c.cfg.Domain)...)
	name := dnsmsg.JoinLabels(labels)
	q := dnsmsg.Question{Name: name, Type: c.cfg.QType, Class: dnsmsg.ClassIN}
	pkt := dnsmsg.Build(id, dnsmsg.FlagRD, []dnsmsg.Question{q}, nil)
	// EDNS OPT: umumkan buffer 4096 agar server bebas membalas >512 byte.
	var opt []byte
	opt = append(opt, 0)
	opt = dnsmsg.AppendU16(opt, dnsmsg.TypeOPT)
	opt = dnsmsg.AppendU16(opt, 4096)
	opt = dnsmsg.AppendU32(opt, 0)
	opt = dnsmsg.AppendU16(opt, 0)
	pkt = append(pkt, opt...)
	// Naikkan ARCOUNT menjadi 1.
	pkt[10] = 0
	pkt[11] = 1
	return pkt
}

// query mengirim satu query dengan retry dan mengembalikan frame jawaban.
func (c *Client) query(sid string, seq, ack, cmd uint32, data []byte) (codec.Frame, error) {
	var lastErr error
	for attempt := 0; attempt < c.cfg.Retry; attempt++ {
		id := uint16(randUint16())
		pkt := c.buildQuery(id, sid, seq, ack, cmd, data)
		if _, err := c.udp.Write(pkt); err != nil {
			lastErr = err
			continue
		}
		c.udp.SetReadDeadline(time.Now().Add(c.cfg.Timeout))
		buf := make([]byte, 4096)
		for {
			n, err := c.udp.Read(buf)
			if err != nil {
				lastErr = err
				break
			}
			msg, err := dnsmsg.Parse(buf[:n])
			if err != nil {
				lastErr = err
				continue
			}
			if msg.ID != id {
				continue
			}
			rcode := msg.Flags & 0xF
			if rcode != 0 {
				return codec.Frame{}, fmt.Errorf("resolver menjawab rcode=%d (qtype=%s mungkin diblokir di jalur ini)", rcode, qtypeName(c.cfg.QType))
			}
			var rdatas [][]byte
			for _, rr := range msg.Answers {
				if rr.Type == c.cfg.QType {
					rdatas = append(rdatas, rr.RData)
				}
			}
			if len(rdatas) == 0 {
				return codec.Frame{}, fmt.Errorf("jawaban kosong untuk qtype=%s", qtypeName(c.cfg.QType))
			}
			raw, err := codec.DecodeRData(c.cfg.QType, rdatas, c.cfg.Domain)
			if err != nil {
				return codec.Frame{}, fmt.Errorf("decode %s gagal: %w", qtypeName(c.cfg.QType), err)
			}
			return codec.DecodeFrame(raw)
		}
	}
	return codec.Frame{}, fmt.Errorf("timeout %d kali: %v", c.cfg.Retry, lastErr)
}

func randUint16() uint16 {
	var b [2]byte
	rand.Read(b[:])
	return uint16(b[0])<<8 | uint16(b[1])
}

func (c *Client) handleConn(ctx context.Context, local net.Conn) error {
	defer local.Close()
	c.logf("sesi lokal dari %s", local.RemoteAddr())
	produce := func(queue *byteQueue) {
		go func() {
			buf := make([]byte, 4096)
			for {
				n, err := local.Read(buf)
				if n > 0 {
					queue.append(append([]byte(nil), buf[:n]...))
				}
				if err != nil {
					if err != io.EOF {
						queue.setEOF(err)
					} else {
						queue.setEOF(nil)
					}
					return
				}
			}
		}()
	}
	deliver := func(b []byte) error {
		_, err := local.Write(b)
		return err
	}
	return c.handleStream(ctx, produce, deliver)
}

// handlePacketSession menjalankan satu sesi VPN: paket IP dari PacketIn
// diserahkan ke tunnel, paket balasan disalurkan ke PacketOut.
func (c *Client) handlePacketSession(ctx context.Context) error {
	produce := func(queue *byteQueue) {
		go func() {
			for {
				select {
				case <-ctx.Done():
					queue.setEOF(ctx.Err())
					return
				case pkt, ok := <-c.cfg.PacketIn:
					if !ok {
						queue.setEOF(nil)
						return
					}
					frame := make([]byte, 2+len(pkt))
					frame[0] = byte(len(pkt) >> 8)
					frame[1] = byte(len(pkt))
					copy(frame[2:], pkt)
					queue.append(frame)
				}
			}
		}()
	}
	var reassembly []byte
	deliver := func(b []byte) error {
		reassembly = append(reassembly, b...)
		for len(reassembly) >= 2 {
			n := int(reassembly[0])<<8 | int(reassembly[1])
			if len(reassembly) < 2+n {
				break
			}
			pkt := append([]byte(nil), reassembly[2:2+n]...)
			reassembly = reassembly[2+n:]
			select {
			case c.cfg.PacketOut <- pkt:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	return c.handleStream(ctx, produce, deliver)
}

func (c *Client) handleStream(ctx context.Context, produce func(*byteQueue), deliver func([]byte) error) error {
	sid := randomSID()
	sidLabel := sid
	if c.cfg.Token != "" {
		sidLabel = sid + "-" + c.cfg.Token
	}
	c.logf("sesi tunnel sid=%s mode=%s", sid, modeOrSSH(c.cfg.Mode))
	queue := &byteQueue{}
	produce(queue)

	var inflight []byte
	var inflightSeq uint32
	nextSeq := uint32(1)
	ackRecv := uint32(0)
	synDone := false
	finSent := false
	downExpected := uint32(1)
	downAck := uint32(0)

	for iter := 0; iter < 200000; iter++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		// Tentukan query berikutnya.
		var cmd, seq uint32
		var data []byte
		isFIN := false
		switch {
		case !synDone:
			if c.cfg.Mode == "vpn" {
				cmd = codec.CmdSYNVPN
			} else {
				cmd = codec.CmdSYN
			}
			seq = 0
		case queue.isEOF() && queue.len() == 0 && inflight == nil && !finSent:
			cmd, seq, isFIN = codec.CmdFIN, nextSeq, true
		case inflight != nil:
			cmd, seq, data = codec.CmdData, inflightSeq, inflight
		case queue.len() > 0:
			inflight = queue.peek(upstreamChunk)
			inflightSeq = nextSeq
			cmd, seq, data = codec.CmdData, inflightSeq, inflight
		default:
			cmd, seq = codec.CmdData, ackRecv // poll
		}

		fr, err := c.query(sidLabel, seq, downAck, cmd, data)
		if err != nil {
			return err
		}
		if fr.Flags&codec.FlagRST != 0 {
			return fmt.Errorf("server menolak sesi (RST)")
		}
		if !synDone {
			synDone = true
			c.logf("sid=%s tunnel tersambung (SYN ack)", sid)
			if c.cfg.Mode == "vpn" && len(fr.Data) == 4 && c.cfg.OnAssigned != nil {
				c.cfg.OnAssigned(net.IP(fr.Data).String())
			}
		}

		// Proses ACK upstream.
		if inflight != nil && fr.Ack >= inflightSeq {
			queue.shift(len(inflight))
			ackRecv = fr.Ack
			nextSeq = inflightSeq + 1
			inflight = nil
		} else if fr.Ack > ackRecv {
			ackRecv = fr.Ack
		}
		if isFIN && fr.Ack >= seq {
			finSent = true
		}

		// Proses data downstream (berurutan).
		progressed := false
		if fr.Seq != 0 && fr.Seq == downExpected && len(fr.Data) > 0 {
			if werr := deliver(fr.Data); werr != nil {
				return werr
			}
			downExpected++
			downAck = fr.Seq
			progressed = true
		}

		if fr.Flags&codec.FlagEOF != 0 {
			// Beritahu server sesi selesai (best effort, tanpa menunggu).
			pkt := c.buildQuery(randUint16(), sidLabel, ackRecv, downAck, codec.CmdRST, nil)
			c.udp.Write(pkt)
			c.logf("sid=%s selesai (EOF dari server), total ack-down=%d", sid, downAck)
			return nil
		}

		if !progressed && fr.Seq == 0 && inflight == nil && queue.len() == 0 {
			time.Sleep(60 * time.Millisecond)
		}
	}
	return fmt.Errorf("batas iterasi sesi tercapai")
}

func modeOrSSH(m string) string {
	if m == "" {
		return "ssh"
	}
	return m
}
