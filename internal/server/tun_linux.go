//go:build linux

package server

import (
	"fmt"
	"os"
	"sync"
	"syscall"
	"unsafe"
)

const (
	iffTun    = 0x0001
	iffNoPI   = 0x1000
	tunSetIFF = 0x400454ca // _IOW('T', 202, int)
)

type ifReq struct {
	Name  [16]byte
	Flags uint16
	Pad   [22]byte
}

type realTun struct {
	f    *os.File
	ch   chan []byte
	mu   sync.Mutex
	done chan struct{}
	once sync.Once
}

// OpenTun membuka (dan bila perlu membuat) perangkat TUN bernama name.
func OpenTun(name string) (TunDevice, error) {
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("buka /dev/net/tun: %w", err)
	}
	var ifr ifReq
	copy(ifr.Name[:], name)
	ifr.Flags = iffTun | iffNoPI
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(),
		uintptr(tunSetIFF), uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		f.Close()
		return nil, fmt.Errorf("TUNSETIFF %s: %v", name, errno)
	}
	dev := &realTun{f: f, ch: make(chan []byte, 128), done: make(chan struct{})}
	go dev.readLoop()
	return dev, nil
}

func (d *realTun) readLoop() {
	buf := make([]byte, 4096)
	for {
		n, err := d.f.Read(buf)
		if err != nil {
			close(d.ch)
			return
		}
		if n == 0 {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		select {
		case d.ch <- pkt:
		case <-d.done:
			return
		}
	}
}

func (d *realTun) WritePacket(pkt []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.f.Write(pkt)
	return err
}

func (d *realTun) Packets() <-chan []byte { return d.ch }

func (d *realTun) Close() error {
	var err error
	d.once.Do(func() {
		close(d.done)
		err = d.f.Close()
	})
	return err
}
