// Mode VPN: sesi tunnel membawa paket IP (bukan stream TCP ke SSH).
//
// Server memiliki satu perangkat TUN (`fttun0`, dibuat/diatur oleh
// installer lewat ip tuntap + NAT). Setiap sesi VPN mendapat satu IP
// virtual dari pool 10.13.0.2-254. Paket dari client di-decode dari
// stream sesi (format: uint16 BE panjang + paket IP), ditulis ke TUN,
// kernel VPS meneruskannya ke internet (NAT), dan paket balasan yang
// datang dari TUN disalurkan kembali ke sesi berdasarkan IP tujuan.
//
// Di APK (Android VpnService) pola yang sama dipakai dari sisi client:
// paket dari TUN Android diserahkan ke sesi, paket balasan ditulis ke
// TUN Android. Kernel di kedua ujunglah yang mengurus TCP/IP aplikasi.
package server

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// TunDevice adalah perangkat TUN level paket (implementasi nyata:
// realTun berbasis /dev/net/tun; implementasi palsu dipakai di test).
type TunDevice interface {
	WritePacket(pkt []byte) error
	Packets() <-chan []byte
}

const tunPrefix = "10.13.0."

type tunManager struct {
	dev  TunDevice
	mu   sync.Mutex
	byIP map[string]*session
	next int
}

func newTunManager(dev TunDevice) *tunManager {
	return &tunManager{dev: dev, byIP: map[string]*session{}, next: 2}
}

func (m *tunManager) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.byIP)
}

// allocate memberi sesi satu IP virtual dan membuat koneksi sesi-nya.
func (m *tunManager) allocate(sess *session) (*tunConn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for tries := 0; tries < 253; tries++ {
		host := m.next
		m.next++
		if m.next > 254 {
			m.next = 2
		}
		ip := fmt.Sprintf("%s%d", tunPrefix, host)
		if _, used := m.byIP[ip]; used {
			continue
		}
		conn := &tunConn{mgr: m, in: make(chan []byte, 64), closed: make(chan struct{})}
		sess.vpnIP = ip
		sess.mode = "vpn"
		sess.tunConn = conn
		m.byIP[ip] = sess
		return conn, nil
	}
	return nil, fmt.Errorf("pool IP VPN habis")
}

func (m *tunManager) unregister(ip string) {
	if ip == "" {
		return
	}
	m.mu.Lock()
	delete(m.byIP, ip)
	m.mu.Unlock()
}

// routeLoop menyalurkan paket dari perangkat TUN ke sesi tujuan.
func (m *tunManager) routeLoop(done <-chan struct{}, logf func(string, ...any)) {
	for {
		select {
		case <-done:
			return
		case pkt := <-m.dev.Packets():
			if len(pkt) < 20 {
				continue
			}
			dst := net.IP(pkt[16:20]).String()
			m.mu.Lock()
			sess := m.byIP[dst]
			m.mu.Unlock()
			if sess == nil || sess.tunConn == nil {
				continue
			}
			cp := append([]byte(nil), pkt...)
			select {
			case sess.tunConn.in <- cp:
			default:
				logf("paket VPN ke %s dibuang (antrian sesi penuh)", dst)
			}
		}
	}
}

// tunConn adalah net.Conn semu di atas sesi VPN. Arah client->server
// adalah stream berbingkai [len:2][paket IP] yang diurai menjadi
// paket-paket untuk ditulis ke TUN; arah sebaliknya membingkai paket
// dari TUN menjadi stream yang sama.
type tunConn struct {
	mgr    *tunManager
	in     chan []byte
	closed chan struct{}
	once   sync.Once

	wmu  sync.Mutex
	wbuf []byte

	rmu  sync.Mutex
	rbuf []byte
}

func (c *tunConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.wbuf = append(c.wbuf, p...)
	for len(c.wbuf) >= 2 {
		n := int(binary.BigEndian.Uint16(c.wbuf[:2]))
		if len(c.wbuf) < 2+n {
			break
		}
		pkt := append([]byte(nil), c.wbuf[2:2+n]...)
		c.wbuf = c.wbuf[2+n:]
		if n == 0 {
			continue
		}
		if err := c.mgr.dev.WritePacket(pkt); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (c *tunConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.rbuf) == 0 {
		select {
		case <-c.closed:
			return 0, io.EOF
		case pkt := <-c.in:
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
			c.rbuf = append(c.rbuf[:0], hdr[:]...)
			c.rbuf = append(c.rbuf, pkt...)
		}
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *tunConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *tunConn) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.ParseIP("10.13.0.1")} }
func (c *tunConn) RemoteAddr() net.Addr             { return &net.TCPAddr{IP: net.ParseIP("10.13.0.2")} }
func (c *tunConn) SetDeadline(time.Time) error      { return nil }
func (c *tunConn) SetReadDeadline(time.Time) error  { return nil }
func (c *tunConn) SetWriteDeadline(time.Time) error { return nil }
