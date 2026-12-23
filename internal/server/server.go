// Package server adalah server tunnel SlowDNS versi SSH.
//
// Ia mendengarkan UDP 53 sebagai authoritative untuk domain NS yang
// didelegasikan (mis. ns-ft98.example.ccwu.cc), menerima frame tunnel
// yang disisipkan pada nama query (protokol: lihat PROTOCOL.md), lalu
// meneruskan stream TCP-nya ke OpenSSH lokal (127.0.0.1:22 secara bawaan).
// Jawaban disusun sesuai QType pilihan client (lihat internal/codec).
package server

import (
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ftssh/internal/codec"
	"ftssh/internal/dnsmsg"
	"ftssh/internal/qtype"
)

var b32hex = base32.HexEncoding.WithPadding(base32.NoPadding)

// Config konfigurasi server.
type Config struct {
	Listen      string   // mis. "0.0.0.0:53"
	Domain      string   // suffix NS, mis. ns-ft98.1bin.ccwu.cc
	Target      string   // tujuan TCP lokal, mis. 127.0.0.1:22
	Allowed     []uint16 // QType yang diterima; nil/kosong = recommended
	StatusFile  string
	IdleTimeout time.Duration
	MaxSessions int
	DialTimeout time.Duration
	Logger      io.Writer
}

// Server menjalankan tunnel.
type Server struct {
	cfg     Config
	allowed map[uint16]bool
	conn    net.PacketConn

	mu       sync.Mutex
	sessions map[string]*session
	queries  int64
	bytesUp  int64
	bytesDn  int64
	qcounts  map[uint16]int64
	started  time.Time

	statusMu   sync.Mutex
	lastStatus time.Time
	closing    chan struct{}
	closeOnce  sync.Once
}

type session struct {
	id      string
	conn    net.Conn
	mu      sync.Mutex
	writeMu sync.Mutex
	queue   []byte // byte dari target, belum dikirim sebagai pending
	pending []byte
	pendSeq uint32
	hasPend bool
	nextOut uint32
	inLast  uint32
	eof     bool
	closed  bool
	last    time.Time
	bytesUp int64
	bytesDn int64
	// counted* = bytes* yang sudah diakumulasi ke counter global server.
	countedUp int64
	countedDn int64
}

// New membuat server (belum listen).
func New(cfg Config) *Server {
	if cfg.Target == "" {
		cfg.Target = "127.0.0.1:22"
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 180 * time.Second
	}
	if cfg.MaxSessions == 0 {
		cfg.MaxSessions = 128
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = os.Stderr
	}
	allowed := map[uint16]bool{}
	list := cfg.Allowed
	if len(list) == 0 {
		list = qtype.Recommended()
	}
	for _, c := range list {
		allowed[c] = true
	}
	return &Server{
		cfg: cfg, allowed: allowed,
		sessions: map[string]*session{},
		qcounts:  map[uint16]int64{},
		closing:  make(chan struct{}),
	}
}

func (s *Server) logf(format string, a ...any) {
	fmt.Fprintf(s.cfg.Logger, time.Now().Format(time.RFC3339)+" ftssh-server "+format+"\n", a...)
}

// ListenAndServe memblokir sampai Close dipanggil.
func (s *Server) ListenAndServe() error {
	pc, err := net.ListenPacket("udp", s.cfg.Listen)
	if err != nil {
		return err
	}
	s.conn = pc
	s.started = time.Now()
	s.logf("listen %s domain=%s target=%s allowed=%s",
		s.cfg.Listen, s.cfg.Domain, s.cfg.Target, qtype.JoinNames(s.allowedCodes()))
	go s.reapLoop()
	defer func() {
		s.writeStatus(true)
		pc.Close()
	}()
	buf := make([]byte, 4096)
	for {
		pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.closing:
				return nil
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		if resp := s.HandlePacket(buf[:n]); resp != nil {
			pc.WriteTo(resp, addr)
		}
	}
}

// Close menghentikan server dan semua sesi.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		close(s.closing)
		s.mu.Lock()
		for _, sess := range s.sessions {
			sess.conn.Close()
		}
		s.sessions = map[string]*session{}
		s.mu.Unlock()
		if s.conn != nil {
			s.conn.Close()
		}
	})
}

func (s *Server) reapLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.closing:
			return
		case <-t.C:
			s.reapOld()
		}
	}
}

func (s *Server) reapOld() {
	cutoff := time.Now().Add(-s.cfg.IdleTimeout)
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.sessions {
		sess.mu.Lock()
		idle := sess.last.Before(cutoff)
		sess.mu.Unlock()
		if idle {
			sess.conn.Close()
			delete(s.sessions, id)
		}
	}
}

const (
	rcodeOK       = 0
	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeRefused  = 5
)

func responseFlags(q *dnsmsg.Message, rcode uint16) uint16 {
	f := uint16(dnsmsg.FlagQR | dnsmsg.FlagAA)
	if q != nil && q.Flags&dnsmsg.FlagRD != 0 {
		f |= dnsmsg.FlagRD
	}
	return f | (rcode & 0xF)
}

// HandlePacket memproses satu paket query dan mengembalikan paket jawaban
// (nil bila paket tidak bisa diproses sama sekali).
func (s *Server) HandlePacket(pkt []byte) []byte {
	q, err := dnsmsg.Parse(pkt)
	if err != nil || len(q.Questions) == 0 {
		return nil
	}
	ques := q.Questions[0]
	domain := strings.ToLower(strings.TrimSuffix(s.cfg.Domain, "."))
	qlabels := dnsmsg.SplitLabels(ques.Name)
	dlabels := dnsmsg.SplitLabels(domain)

	// Diagnostik pada apex domain NS itu sendiri.
	if ques.Name == domain {
		return s.handleApex(q, ques)
	}
	// Bukan di bawah domain NS yang didelegasikan -> REFUSED.
	if !hasSuffix(qlabels, dlabels) || len(qlabels) <= len(dlabels) {
		return dnsmsg.Build(q.ID, responseFlags(q, rcodeRefused),
			[]dnsmsg.Question{ques}, nil)
	}
	body := qlabels[:len(qlabels)-len(dlabels)]
	// body minimal: <data>.<sid>.<seq>.<ack>.<cmd>
	if len(body) < 4 {
		return dnsmsg.Build(q.ID, responseFlags(q, rcodeFormErr),
			[]dnsmsg.Question{ques}, nil)
	}
	n := len(body)
	sid := body[n-4]
	seq, err1 := strconv.ParseUint(body[n-3], 10, 32)
	ack, err2 := strconv.ParseUint(body[n-2], 10, 32)
	cmd, err3 := strconv.ParseUint(body[n-1], 10, 32)
	dataLabel := strings.Join(body[:n-4], "")
	if err1 != nil || err2 != nil || err3 != nil || !validSID(sid) {
		return dnsmsg.Build(q.ID, responseFlags(q, rcodeFormErr),
			[]dnsmsg.Question{ques}, nil)
	}
	if !s.allowed[ques.Type] {
		s.logf("qtype %s tidak diizinkan (query sid=%s)", qtypeName(ques.Type), sid)
		return dnsmsg.Build(q.ID, responseFlags(q, rcodeRefused),
			[]dnsmsg.Question{ques}, nil)
	}
	var data []byte
	if dataLabel != "" && dataLabel != "x" {
		data, err = b32hex.DecodeString(strings.ToUpper(dataLabel))
		if err != nil {
			return dnsmsg.Build(q.ID, responseFlags(q, rcodeFormErr),
				[]dnsmsg.Question{ques}, nil)
		}
	}

	s.mu.Lock()
	s.queries++
	s.qcounts[ques.Type]++
	sess := s.sessions[sid]
	s.mu.Unlock()

	frameFor := func(f codec.Frame) []byte {
		return s.frameResponse(q, ques, domain, f)
	}

	if uint32(cmd) == codec.CmdRST {
		if sess != nil {
			s.removeSession(sid, sess)
		}
		return frameFor(codec.Frame{Flags: codec.FlagRST})
	}

	if uint32(cmd) == codec.CmdSYN && sess == nil {
		ns, err := s.newSession(sid)
		if err != nil {
			s.logf("sid=%s dial %s gagal: %v", sid, s.cfg.Target, err)
			return frameFor(codec.Frame{Flags: codec.FlagRST})
		}
		sess = ns
	}

	if sess == nil {
		return frameFor(codec.Frame{Flags: codec.FlagRST})
	}

	fr := sess.handle(uint32(seq), uint32(ack), uint32(cmd), data, ques.Type, s)
	s.mu.Lock()
	s.bytesUp += sess.bytesUp - sess.countedUp
	sess.countedUp = sess.bytesUp
	s.bytesDn += sess.bytesDn - sess.countedDn
	sess.countedDn = sess.bytesDn
	s.mu.Unlock()
	s.maybeStatus()
	return frameFor(fr)
}

func (s *Server) handleApex(q *dnsmsg.Message, ques dnsmsg.Question) []byte {
	domain := strings.ToLower(strings.TrimSuffix(s.cfg.Domain, "."))
	switch ques.Type {
	case dnsmsg.TypeNS:
		rr := dnsmsg.RR{Name: domain, Type: ques.Type, TTL: 300,
			RData: dnsmsg.EncodeName(domain)}
		return dnsmsg.Build(q.ID, responseFlags(q, rcodeOK),
			[]dnsmsg.Question{ques}, []dnsmsg.RR{rr})
	case dnsmsg.TypeSOA:
		out := dnsmsg.EncodeName(domain)
		out = append(out, dnsmsg.EncodeName("hostmaster."+domain)...)
		for _, v := range []uint32{1, 7200, 600, 1209600, 60} {
			out = dnsmsg.AppendU32(out, v)
		}
		rr := dnsmsg.RR{Name: domain, Type: ques.Type, TTL: 300, RData: out}
		return dnsmsg.Build(q.ID, responseFlags(q, rcodeOK),
			[]dnsmsg.Question{ques}, []dnsmsg.RR{rr})
	default:
		return dnsmsg.Build(q.ID, responseFlags(q, rcodeRefused),
			[]dnsmsg.Question{ques}, nil)
	}
}

func qtypeName(code uint16) string {
	if n := qtype.Name(code); n != "" {
		return n
	}
	return strconv.Itoa(int(code))
}

func hasSuffix(labels, suffix []string) bool {
	if len(labels) < len(suffix) {
		return false
	}
	tail := labels[len(labels)-len(suffix):]
	for i := range suffix {
		if tail[i] != suffix[i] {
			return false
		}
	}
	return true
}

func validSID(sid string) bool {
	if len(sid) != 8 {
		return false
	}
	for _, c := range sid {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (s *Server) newSession(sid string) (*session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sessions) >= s.cfg.MaxSessions {
		return nil, fmt.Errorf("batas sesi tercapai")
	}
	conn, err := net.DialTimeout("tcp", s.cfg.Target, s.cfg.DialTimeout)
	if err != nil {
		return nil, err
	}
	sess := &session{id: sid, conn: conn, nextOut: 1, last: time.Now()}
	s.sessions[sid] = sess
	go sess.reader(s)
	s.logf("sid=%s sesi baru ke %s", sid, s.cfg.Target)
	return sess, nil
}

func (s *Server) removeSession(sid string, sess *session) {
	s.mu.Lock()
	if cur, ok := s.sessions[sid]; ok && cur == sess {
		delete(s.sessions, sid)
	}
	s.mu.Unlock()
	sess.conn.Close()
}

// handle menerapkan satu query client ke sesi dan mengembalikan frame jawaban.
func (sess *session) handle(seq, ack, cmd uint32, data []byte, code uint16, srv *Server) codec.Frame {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.last = time.Now()

	// --- upstream: client -> SSH ---
	if len(data) > 0 && seq == sess.inLast+1 {
		// net.Conn dari reader goroutine dibaca; penulisan di sini aman
		// karena satu query diproses berurutan per sesi dari loop server.
		sess.writeMu.Lock()
		_, werr := sess.conn.Write(data)
		sess.writeMu.Unlock()
		if werr == nil {
			sess.inLast = seq
			sess.bytesUp += int64(len(data))
		}
	}
	if cmd == codec.CmdFIN && seq == sess.inLast+1 {
		sess.inLast = seq
		sess.conn.Close()
		sess.closed = true
	}

	// --- downstream: SSH -> client (stop-and-wait berbasis ack client) ---
	if sess.hasPend && ack >= sess.pendSeq {
		sess.bytesDn += int64(len(sess.pending))
		sess.pending = nil
		sess.hasPend = false
	}
	payloadCap := codec.Capacity(code) - 12
	if payloadCap < 1 {
		payloadCap = 1
	}
	if sess.hasPend && len(sess.pending) > payloadCap {
		excess := append([]byte(nil), sess.pending[payloadCap:]...)
		sess.queue = append(excess, sess.queue...)
		sess.pending = sess.pending[:payloadCap]
	}
	if !sess.hasPend && len(sess.queue) > 0 {
		n := payloadCap
		if len(sess.queue) < n {
			n = len(sess.queue)
		}
		sess.pending = append([]byte(nil), sess.queue[:n]...)
		sess.queue = sess.queue[n:]
		sess.pendSeq = sess.nextOut
		sess.nextOut++
		sess.hasPend = true
	}
	fr := codec.Frame{Ack: sess.inLast}
	if sess.hasPend {
		fr.Seq = sess.pendSeq
		fr.Data = append([]byte(nil), sess.pending...)
	} else if sess.eof || sess.closed {
		fr.Flags = codec.FlagEOF
	}
	_ = srv
	return fr
}

func (sess *session) reader(srv *Server) {
	buf := make([]byte, 512)
	for {
		n, err := sess.conn.Read(buf)
		if n > 0 {
			sess.mu.Lock()
			sess.queue = append(sess.queue, buf[:n]...)
			sess.last = time.Now()
			sess.mu.Unlock()
		}
		if err != nil {
			sess.mu.Lock()
			sess.eof = true
			sess.mu.Unlock()
			return
		}
	}
}

func (s *Server) frameResponse(q *dnsmsg.Message, ques dnsmsg.Question, domain string, f codec.Frame) []byte {
	rdatas, err := codec.EncodeRData(ques.Type, codec.EncodeFrame(f), domain)
	if err != nil {
		s.logf("encode qtype=%s gagal: %v", qtypeName(ques.Type), err)
		return dnsmsg.Build(q.ID, responseFlags(q, rcodeServFail),
			[]dnsmsg.Question{ques}, nil)
	}
	ans := make([]dnsmsg.RR, 0, len(rdatas))
	for _, rd := range rdatas {
		ans = append(ans, dnsmsg.RR{Name: ques.Name, Type: ques.Type, TTL: 60, RData: rd})
	}
	return dnsmsg.Build(q.ID, responseFlags(q, rcodeOK),
		[]dnsmsg.Question{ques}, ans)
}

func (s *Server) allowedCodes() []uint16 {
	var out []uint16
	for c := range s.allowed {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (s *Server) maybeStatus() {
	if s.cfg.StatusFile == "" {
		return
	}
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	if time.Since(s.lastStatus) < 2*time.Second {
		return
	}
	s.lastStatus = time.Now()
	go s.writeStatus(false)
}

func (s *Server) writeStatus(force bool) {
	if s.cfg.StatusFile == "" {
		return
	}
	s.mu.Lock()
	qc := map[string]int64{}
	for c, n := range s.qcounts {
		qc[qtypeName(c)] = n
	}
	st := map[string]any{
		"started_at":   s.started.Format(time.RFC3339),
		"domain":       s.cfg.Domain,
		"target":       s.cfg.Target,
		"allowed":      qtype.JoinNames(s.allowedCodes()),
		"sessions":     len(s.sessions),
		"max_sessions": s.cfg.MaxSessions,
		"queries":      s.queries,
		"bytes_up":     s.bytesUp,
		"bytes_down":   s.bytesDn,
		"qtype_counts": qc,
		"updated_at":   time.Now().Format(time.RFC3339),
	}
	s.mu.Unlock()
	b, _ := json.MarshalIndent(st, "", "  ")
	dir := filepath.Dir(s.cfg.StatusFile)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	tmp := s.cfg.StatusFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err == nil {
		os.Rename(tmp, s.cfg.StatusFile)
	}
}
