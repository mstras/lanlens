package scan

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"github.com/mstras/lanlens/internal/sysexec"
	"net"
	"strings"
	"syscall"
	"time"
)

const ethPArp = 0x0806

// ArpSweep uses BPF for a real ARP sweep when running as root (the background service),
// and falls back to poking hosts + reading the ARP cache when unprivileged.
func ArpSweep(it Iface, timeout time.Duration, retries int) (map[string]string, bool, error) {
	res, err := bpfSweep(it, timeout, retries)
	if err == nil {
		return res, false, nil
	}
	res, err2 := cacheSweep(it, timeout)
	if err2 != nil {
		return nil, true, err2
	}
	return res, true, nil
}

func openBPF() (int, error) {
	for i := 0; i < 256; i++ {
		fd, err := syscall.Open(fmt.Sprintf("/dev/bpf%d", i), syscall.O_RDWR, 0)
		if err == nil {
			return fd, nil
		}
		if err != syscall.EBUSY {
			return -1, err
		}
	}
	return -1, fmt.Errorf("no free bpf device")
}

func bpfSweep(it Iface, timeout time.Duration, retries int) (map[string]string, error) {
	fd, err := openBPF()
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	//lint:ignore SA1019 the syscall BPF helpers are frozen but still work on darwin
	if err := syscall.SetBpfInterface(fd, it.Name); err != nil {
		return nil, err
	}
	_ = syscall.SetBpfImmediate(fd, 1)
	_ = syscall.SetBpfHeadercmpl(fd, 1)
	blen, err := syscall.BpfBuflen(fd)
	if err != nil {
		return nil, err
	}
	tv := syscall.NsecToTimeval(int64(100 * time.Millisecond))
	_ = syscall.SetBpfTimeout(fd, &tv)

	found := map[string]string{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, blen)
		deadline := time.Now().Add(time.Duration(retries+1)*timeout + 2*time.Second)
		for time.Now().Before(deadline) {
			n, err := syscall.Read(fd, buf)
			if err != nil || n <= 0 {
				continue
			}
			p := buf[:n]
			for len(p) >= 18 {
				caplen := int(binary.LittleEndian.Uint32(p[8:12]))
				hdrlen := int(binary.LittleEndian.Uint16(p[16:18]))
				if hdrlen+caplen > len(p) {
					break
				}
				pkt := p[hdrlen : hdrlen+caplen]
				if mac, ip, ok := parseARPReply(pkt); ok && it.Net.Contains(ip) {
					found[mac] = ip.String()
				}
				adv := (hdrlen + caplen + 3) &^ 3
				if adv <= 0 || adv > len(p) {
					break
				}
				p = p[adv:]
			}
		}
	}()
	for r := 0; r <= retries; r++ {
		for _, ip := range Hosts(it.Net) {
			if _, err := syscall.Write(fd, arpRequest(it.MAC, it.IP, ip)); err != nil {
				return nil, err
			}
			time.Sleep(500 * time.Microsecond)
		}
		time.Sleep(timeout)
	}
	<-done
	return found, nil
}

func arpRequest(srcMAC net.HardwareAddr, srcIP, dstIP net.IP) []byte {
	b := make([]byte, 42)
	copy(b[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(b[6:12], srcMAC)
	binary.BigEndian.PutUint16(b[12:14], ethPArp)
	binary.BigEndian.PutUint16(b[14:16], 1)
	binary.BigEndian.PutUint16(b[16:18], 0x0800)
	b[18], b[19] = 6, 4
	binary.BigEndian.PutUint16(b[20:22], 1)
	copy(b[22:28], srcMAC)
	copy(b[28:32], srcIP.To4())
	copy(b[38:42], dstIP.To4())
	return b
}

func parseARPReply(b []byte) (string, net.IP, bool) {
	if len(b) < 42 || binary.BigEndian.Uint16(b[12:14]) != ethPArp || binary.BigEndian.Uint16(b[20:22]) != 2 {
		return "", nil, false
	}
	return net.HardwareAddr(bytes.Clone(b[22:28])).String(), net.IP(bytes.Clone(b[28:32])), true
}

// "? (192.168.1.1) at 4:d4:c4:11:22:1 on en0 ifscope [ethernet]"
func readARPTable() (map[string]string, error) {
	out, err := sysexec.Command("/usr/sbin/arp", "-an").Output()
	if err != nil {
		return nil, err
	}
	res := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[2] != "at" {
			continue
		}
		ip := strings.Trim(f[1], "()")
		if mac := NormMAC(f[3]); mac != "" {
			res[ip] = mac
		}
	}
	return res, nil
}
