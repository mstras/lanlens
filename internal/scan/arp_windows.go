package scan

import (
	"encoding/binary"
	"net"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	iphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	sendARP  = iphlpapi.NewProc("SendARP")
)

// ArpSweep uses the Win32 SendARP API, which sends real ARP requests without admin rights or Npcap.
func ArpSweep(it Iface, timeout time.Duration, retries int) (map[string]string, bool, error) {
	if err := sendARP.Find(); err != nil {
		res, err := cacheSweep(it, timeout)
		return res, true, err
	}
	found := map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	for _, ip := range Hosts(it.Net) {
		wg.Add(1)
		sem <- struct{}{}
		go func(ip net.IP) {
			defer wg.Done()
			defer func() { <-sem }()
			for r := 0; r <= retries; r++ {
				if mac := sendArp(ip); mac != "" {
					mu.Lock()
					found[mac] = ip.String()
					mu.Unlock()
					return
				}
			}
		}(ip)
	}
	wg.Wait()
	return found, false, nil
}

func sendArp(ip net.IP) string {
	dst := binary.LittleEndian.Uint32(ip.To4())
	var buf [2]uint32
	size := uint32(6)
	r, _, _ := sendARP.Call(uintptr(dst), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 || size != 6 {
		return ""
	}
	b := (*[8]byte)(unsafe.Pointer(&buf[0]))
	return NormMAC(net.HardwareAddr(b[:6]).String())
}

// "  192.168.1.1           04-d4-c4-11-22-01     dynamic"
func readARPTable() (map[string]string, error) {
	cmd := exec.Command("arp", "-a")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	res := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && net.ParseIP(f[0]) != nil && strings.EqualFold(f[2], "dynamic") {
			if mac := NormMAC(f[1]); mac != "" {
				res[f[0]] = mac
			}
		}
	}
	return res, nil
}
