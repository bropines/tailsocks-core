// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package lanaddr

// What Linux says about an interface. It only reads files, so its test runs on
// every system.
//
// On Linux anybody with the rights can name an interface as they like, so it
// is what the kernel says in sysfs that counts. Only Ethernet frames are taken
// (type 1). WireGuard, NetBird, Tailscale and other tun devices, PPP and IPsec
// have none. A tap device has them, such as those of OpenVPN, ZeroTier and
// tinc, but also "tun_flags". Then the interface must be one of:
//
//   - a device of a bus ("device"), but no mobile modem. That is Ethernet and
//     Wi-Fi, also as a hotspot and in a virtual machine.
//   - a bridge, such as those of Docker, libvirt and LXC. One with a VXLAN,
//     Geneve or similar port is a network over another one.
//   - a VLAN or a bond, if all that is below it is certain too.
//   - vboxnetN or vmnetN, of VirtualBox and VMware. These drivers say nothing
//     else, but the interface must also be none of the kinds above.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var machinesNet = regexp.MustCompile(`^(vboxnet|vmnet)[0-9]+$`)

// overlays are the kinds of a bridge's port that lead over another network.
var overlays = []string{"vxlan", "geneve", "l2tpeth", "gretap", "wireguard", "wwan"}

// kindInSysfs returns what the interface is. root is /sys/class/net, except in
// tests.
func kindInSysfs(root, name string, depth int) (Kind, error) {
	no := func(why string) (Kind, error) { return "", fmt.Errorf("%s: %w: %s", name, ErrNotLocal, why) }
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') || depth > 4 {
		return no("it cannot be looked up")
	}
	dir := filepath.Join(root, name)
	frames, err := os.ReadFile(filepath.Join(dir, "type"))
	if err != nil {
		return no(err.Error())
	}
	if t := strings.TrimSpace(string(frames)); t != "1" { // ARPHRD_ETHER
		return no("its type is " + t)
	}
	tap, err := exists(filepath.Join(dir, "tun_flags"))
	if err != nil {
		return no(err.Error())
	}
	if tap {
		return no("it is a tun or tap device, as many VPNs have")
	}
	device, err := exists(filepath.Join(dir, "device"))
	if err != nil {
		return no(err.Error())
	}
	kind, err := devType(dir)
	if err != nil {
		return no(err.Error())
	}
	switch kind {
	case "bridge":
		err := below(dir, func(port string) error {
			k, err := devType(filepath.Join(root, port))
			for _, over := range overlays {
				if k == over {
					err = fmt.Errorf("%s is a network over another one (%s)", port, over)
				}
			}
			return err
		})
		if err != nil {
			return no(err.Error())
		}
		return Virtual, nil
	case "vlan", "bond":
		result, n := Physical, 0
		err := below(dir, func(port string) error {
			k, err := kindInSysfs(root, port, depth+1)
			if k == Virtual {
				result = Virtual
			}
			n++
			return err
		})
		if err == nil && n == 0 {
			err = errors.New("nothing is below it")
		}
		if err != nil {
			return no(err.Error())
		}
		return result, nil
	case "", "wlan", "dsa":
		if device {
			return Physical, nil
		}
		if kind == "" && machinesNet.MatchString(name) {
			return Virtual, nil
		}
	}
	return no(fmt.Sprintf("it is neither a device nor a bridge (%q)", kind))
}

func exists(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// devType returns DEVTYPE, or "" without one.
func devType(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "uevent"))
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "DEVTYPE="); ok {
			return v, nil
		}
	}
	return "", nil
}

// below calls f for each interface below the one in dir.
func below(dir string, f func(port string) error) error {
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, file := range files {
		if port, ok := strings.CutPrefix(file.Name(), "lower_"); ok {
			if err := f(port); err != nil {
				return err
			}
		}
	}
	return nil
}
