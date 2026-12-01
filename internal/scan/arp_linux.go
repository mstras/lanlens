package scan

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

const ethPArp = 0x0806

// ArpSweep does a raw ARP sweep (needs root or CAP_NET_RAW), else falls back to the ARP cache.
// It returns mac->ip and whether it ran in limited (cache) mode.
func ArpSweep(it Iface, timeout time.Duration, retries int) (map[string]string, bool, error) {
	res, err := rawSweep(it, timeout, retries)
	if err == nil {
		return res, false, nil
	}
	res, err2 := cacheSweep(it, timeout)
	if err2 != nil {
		return nil, true, err2
	}
	return res, true, nil
}

func rawSweep(it Iface, timeout time.Duration, retries int) (map[string]string, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethPArp)))
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ethPArp), Ifindex: it.Index}); err != nil {
		return nil, err
	}
	tv := syscall.NsecToTimeval(int64(100 * time.Millisecond))
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	found := map[string]string{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		deadline := time.Now().Add(time.Duration(retries+1)*timeout + 2*time.Second)
		for time.Now().Before(deadline) {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil || n < 42 {
				continue
			}
			if mac, ip, ok := parseARPReply(buf[:n]); ok && it.Net.Contains(ip) {
				found[mac] = ip.String()
			}
		}
	}()
	hosts := Hosts(it.Net)
	dst := &syscall.SockaddrLinklayer{Protocol: htons(ethPArp), Ifindex: it.Index, Halen: 6}
	copy(dst.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	for r := 0; r <= retries; r++ {
		for _, ip := range hosts {
			if _, known := lookupIP(found, ip.String()); known {
				continue
			}
			if err := syscall.Sendto(fd, arpRequest(it.MAC, it.IP, ip), 0, dst); err != nil {
				return nil, err
			}
			time.Sleep(500 * time.Microsecond)
		}
		time.Sleep(timeout)
	}
	<-done
	return found, nil
}

func lookupIP(m map[string]string, ip string) (string, bool) {
	for k, v := range m {
		if v == ip {
			return k, true
		}
	}
	return "", false
}

func arpRequest(srcMAC net.HardwareAddr, srcIP, dstIP net.IP) []byte {
	b := make([]byte, 42)
	copy(b[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(b[6:12], srcMAC)
	binary.BigEndian.PutUint16(b[12:14], ethPArp)
	binary.BigEndian.PutUint16(b[14:16], 1)      // ethernet
	binary.BigEndian.PutUint16(b[16:18], 0x0800) // ipv4
	b[18], b[19] = 6, 4
	binary.BigEndian.PutUint16(b[20:22], 1) // request
	copy(b[22:28], srcMAC)
	copy(b[28:32], srcIP.To4())
	copy(b[38:42], dstIP.To4())
	return b
}

func parseARPReply(b []byte) (string, net.IP, bool) {
	if len(b) < 42 || binary.BigEndian.Uint16(b[12:14]) != ethPArp || binary.BigEndian.Uint16(b[20:22]) != 2 {
		return "", nil, false
	}
	mac := net.HardwareAddr(bytes.Clone(b[22:28])).String()
	return mac, net.IP(bytes.Clone(b[28:32])), true
}

func readARPTable() (map[string]string, error) {
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) >= 4 && f[2] == "0x2" {
			if mac := NormMAC(f[3]); mac != "" {
				out[f[0]] = mac
			}
		}
	}
	return out, nil
}
