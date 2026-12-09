package main

// Platform detection. One program runs on both supported devices:
//
//   UniFi Security Gateway (USG 3P) re-flashed with OpenWrt: procd, uci, dropbear, mips64
//   UniFi Cloud Key Gen1 (stock Debian 8 firmware, UniFi removed): systemd, OpenSSH, armv7
//
// Anything else Linux works too (a Raspberry Pi, a VM), just without the LED.

import (
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// version is set at build time: -ldflags "-X main.version=v1.0.0"
var version = "dev"

// isOpenWrt: network, hostname and timezone are changed through uci.
func isOpenWrt() bool {
	_, err := os.Stat("/etc/openwrt_release")
	return err == nil && haveUCI()
}

var (
	modelOnce sync.Once
	modelName string
)

// deviceModel is a short name for the hardware, e.g. "USG" or "Cloud Key".
func deviceModel() string {
	modelOnce.Do(func() {
		raw := readSys("/tmp/sysinfo/model") // OpenWrt
		if raw == "" {
			raw = strings.TrimRight(readSys("/proc/device-tree/model"), "\x00")
		}
		if b, err := os.ReadFile("/etc/board.info"); err == nil { // UniFi firmware
			for _, l := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(l, "board.name=") {
					raw = strings.TrimPrefix(l, "board.name=")
				}
			}
		}
		if raw == "" {
			// Cloud Key Gen1 firmware: /usr/lib/version = "UCK.mtk7623.v1.1.19…"
			if v := readSys("/usr/lib/version"); strings.HasPrefix(v, "UCK.") {
				raw = "UniFi Cloud Key"
			}
		}
		low := strings.ToLower(raw)
		switch {
		case strings.Contains(low, "security gateway"), strings.Contains(low, "usg"):
			modelName = "USG"
		case strings.Contains(low, "cloud key"), strings.Contains(low, "cloudkey"), strings.Contains(low, "uc-ck"):
			modelName = "Cloud Key"
		case raw != "":
			modelName = strings.TrimSpace(raw)
		default:
			modelName = "Linux"
		}
	})
	return modelName
}

// wanIf is the interface the default route uses (eth0 on both supported devices).
func wanIf() string {
	if b, err := os.ReadFile("/proc/net/route"); err == nil {
		for _, line := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) > 2 && f[1] == "00000000" && f[0] != "lo" {
				return f[0]
			}
		}
	}
	return "eth0"
}

// defaultGateway reads /proc/net/route. Addresses there are in the CPU's byte order
// (the USG is big-endian, the Cloud Key and PCs little-endian), hence NativeEndian.
func defaultGateway(ifname string) string {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) > 2 && f[1] == "00000000" && f[0] == ifname {
			if v, err := strconv.ParseUint(f[2], 16, 32); err == nil {
				var ip [4]byte
				binary.NativeEndian.PutUint32(ip[:], uint32(v))
				return net.IP(ip[:]).String()
			}
		}
	}
	return ""
}

// detectTimezone: what the OS is set to, so a new box starts in the right zone.
func detectTimezone() string {
	if tz := readSys("/etc/timezone"); tz != "" { // Debian
		return tz
	}
	if haveUCI() {
		if out, err := exec.Command("uci", "-q", "get", "system.@system[0].zonename").Output(); err == nil {
			if tz := strings.TrimSpace(string(out)); tz != "" {
				return tz
			}
		}
	}
	if l, err := os.Readlink("/etc/localtime"); err == nil {
		if i := strings.Index(l, "zoneinfo/"); i >= 0 {
			return l[i+len("zoneinfo/"):]
		}
	}
	return "UTC"
}

// authorizedKeysFile: dropbear (OpenWrt) or OpenSSH (Debian) root keys.
func authorizedKeysFile() string {
	if _, err := os.Stat("/etc/dropbear"); err == nil {
		if _, err := exec.LookPath("dropbear"); err == nil {
			return "/etc/dropbear/authorized_keys"
		}
	}
	return "/root/.ssh/authorized_keys"
}

// setHostnameDebian changes the hostname on a non-OpenWrt box.
func setHostnameDebian(h string) error {
	if err := os.WriteFile("/etc/hostname", []byte(h+"\n"), 0o644); err != nil {
		return err
	}
	if b, err := os.ReadFile("/etc/hosts"); err == nil {
		lines := strings.Split(string(b), "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, "127.0.1.1") {
				lines[i] = "127.0.1.1\t" + h
			}
		}
		_ = os.WriteFile("/etc/hosts", []byte(strings.Join(lines, "\n")), 0o644)
	}
	return os.WriteFile("/proc/sys/kernel/hostname", []byte(h), 0o644)
}
