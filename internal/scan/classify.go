package scan

import (
	"regexp"
	"strings"
)

var Types = []string{"router", "ap", "switch", "server", "nas", "vm", "computer", "laptop", "phone", "tablet",
	"watch", "tv", "streamer", "speaker", "camera", "doorbell", "printer", "console",
	"iot", "plug", "light", "thermostat", "unknown"}

func ValidType(t string) bool {
	for _, x := range Types {
		if x == t {
			return true
		}
	}
	return false
}

type rule struct {
	re *regexp.Regexp
	t  string
}

func rules(pairs ...string) []rule {
	var out []rule
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, rule{regexp.MustCompile(pairs[i]), pairs[i+1]})
	}
	return out
}

var hostRules = rules(
	`iphone|android|pixel|galaxy-?s|oneplus|motorola|-phone|phone-`, "phone",
	`ipad|tablet|kindle|galaxy-?tab`, "tablet",
	`watch`, "watch",
	`macbook|laptop|thinkpad|xps|surface`, "laptop",
	`imac|mac-?mini|mac-?studio|desktop|-pc\b|^pc-|workstation`, "computer",
	`apple-?tv|appletv|roku|chromecast|fire-?tv|^aft[a-z]{1,4}$|shield|google-?tv`, "streamer",
	`\btv\b|-tv|tv-|bravia|webos|vizio|hisense|tcl`, "tv",
	`sonos|homepod|echo|alexa|nest-?(audio|mini|hub)|google-?home`, "speaker",
	`doorbell`, "doorbell",
	`\bring\b|ring-|camera|cam\b|-cam|wyze|arlo|reolink|hikvision|dahua|eufy|blink`, "camera",
	`printer|^hp[a-z0-9]{6}|^npi|brother|epson|canon|mfc-`, "printer",
	`xbox|playstation|ps[345]|nintendo|steamdeck|steam-deck`, "console",
	`synology|diskstation|qnap|truenas|unraid|\bnas\b|-nas|nas-`, "nas",
	`proxmox|pve|esxi|server|server|-srv|srv-|docker|raspberrypi|pihole`, "server",
	`ecobee|thermostat`, "thermostat",
	`hue|lifx|nanoleaf|wiz|govee|bulb|light`, "light",
	`kasa|wemo|plug|outlet`, "plug",
	`esp[-_]|esp32|esp8266|tasmota|shelly|sonoff|tuya|wled|zigbee`, "iot",
	`unifi|\bu6|uap|eero|deco|access-?point|-ap\b|ap-`, "ap",
	`switch|usw-`, "switch",
	`router|gateway|rt-[a-z]{2}\d`, "router",
)

var vendorRules = rules(
	`espressif|tuya|shenzhen|hangzhou|azurewave|murata|silicon labs|texas instruments`, "iot",
	`signify|philips lighting|lifx|nanoleaf|wiz connected`, "light",
	`sonos`, "speaker",
	`roku|nvidia`, "streamer",
	`ring llc|wyze|arlo|reolink|hikvision|dahua|amcrest|eufy`, "camera",
	`ecobee|nest labs`, "thermostat",
	`brother|seiko epson|canon|lexmark|xerox|kyocera`, "printer",
	`nintendo|sony interactive`, "console",
	`synology|qnap`, "nas",
	`raspberry pi`, "server",
	`proxmox|vmware|qemu|xensource|parallels|virtualbox|oracle`, "vm",
	`ubiquiti|eero|ruckus|aruba|cambium|netgear|tp-?link|asustek|linksys|mikrotik|cisco|juniper|zyxel|d-link`, "ap",
	`vizio|lg electronics|hisense|tcl|sharp|funai|vestel`, "tv",
	`amazon technologies|google`, "speaker",
	`intel|realtek|dell|lenovo|micro-star|gigabyte|asrock|hewlett|hp inc|framework|microsoft`, "computer",
	`apple|samsung|motorola|oneplus|xiaomi|huawei|oppo|vivo`, "phone",
)

var portRules = []struct {
	ports []int
	t     string
}{
	{[]int{9100, 631, 515}, "printer"}, {[]int{554, 8554}, "camera"}, {[]int{5000, 5001}, "nas"},
	{[]int{8006}, "server"}, {[]int{32400, 8096, 2375, 2376}, "server"}, {[]int{8008, 8009}, "streamer"},
	{[]int{1400}, "speaker"}, {[]int{3389}, "computer"}, {[]int{62078}, "phone"},
}

// Guess is a best-effort device type from hostname, vendor and open ports.
func Guess(hostname, vendor string, randomized, gateway bool, ports []int) string {
	if gateway {
		return "router"
	}
	h, v := strings.ToLower(hostname), strings.ToLower(vendor)
	if h != "" {
		for _, r := range hostRules {
			if r.re.MatchString(h) {
				return r.t
			}
		}
	}
	if len(ports) > 0 {
		set := map[int]bool{}
		for _, p := range ports {
			set[p] = true
		}
		for _, pr := range portRules {
			for _, p := range pr.ports {
				if set[p] {
					return pr.t
				}
			}
		}
	}
	if v != "" {
		for _, r := range vendorRules {
			if r.re.MatchString(v) {
				return r.t
			}
		}
	}
	if randomized {
		return "phone"
	}
	return "unknown"
}
