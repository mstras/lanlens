package scan

import (
	"encoding/binary"
	"net"
	"strings"
)

var skipIfaces = []string{"lo", "docker", "br-", "veth", "virbr", "tun", "tap", "tailscale", "wg", "zt", "cni",
	"flannel", "kube", "cali", "vxlan", "dummy", "lxc", "vnet", "utun", "awdl", "llw", "bridge", "vmnet",
	"vboxnet", "anpi", "ap1", "gif", "stf", "vEthernet", "VirtualBox", "VMware", "Loopback", "isatap", "Teredo"}

// Iface is a private IPv4 network this machine is attached to.
type Iface struct {
	Name  string
	Index int
	MAC   net.HardwareAddr
	IP    net.IP
	Net   *net.IPNet
}

func (i Iface) CIDR() string { return i.Net.String() }

func skip(name string) bool {
	for _, p := range skipIfaces {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// LocalIfaces lists up, non-virtual interfaces on private IPv4 networks no larger than /20.
func LocalIfaces() []Iface {
	var out []Iface
	ifs, _ := net.Interfaces()
	for _, it := range ifs {
		if it.Flags&net.FlagUp == 0 || it.Flags&net.FlagLoopback != 0 || skip(it.Name) || len(it.HardwareAddr) != 6 {
			continue
		}
		addrs, _ := it.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil || !ipn.IP.IsPrivate() {
				continue
			}
			ones, _ := ipn.Mask.Size()
			if ones < 20 || ones > 30 {
				continue
			}
			n := &net.IPNet{IP: ipn.IP.Mask(ipn.Mask).To4(), Mask: ipn.Mask}
			out = append(out, Iface{Name: it.Name, Index: it.Index, MAC: it.HardwareAddr, IP: ipn.IP.To4(), Net: n})
		}
	}
	return out
}

// Hosts enumerates usable host addresses of a network (excluding network/broadcast).
func Hosts(n *net.IPNet) []net.IP {
	base := binary.BigEndian.Uint32(n.IP.To4())
	ones, bits := n.Mask.Size()
	size := uint32(1) << uint(bits-ones)
	var out []net.IP
	for i := uint32(1); i+1 < size; i++ {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, base+i)
		out = append(out, ip)
	}
	return out
}

func Broadcast(n *net.IPNet) net.IP {
	ip := n.IP.To4()
	out := make(net.IP, 4)
	for i := range ip {
		out[i] = ip[i] | ^n.Mask[i]
	}
	return out
}
