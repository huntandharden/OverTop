package linux

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/huntandharden/OverTop/internal/hal"
)

var tcpStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
	"06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}

// parseProcNetAddr decodes "0100007F:0050" (IPv4) or the 32-hex-digit IPv6 form of
// /proc/net/*. Both store each 32-bit word in host (little-endian) byte order.
func parseProcNetAddr(s string) (net.IP, uint16, error) {
	host, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return nil, 0, fmt.Errorf("bad address %q", s)
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return nil, 0, err
	}
	raw, err := hex.DecodeString(host)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return nil, 0, fmt.Errorf("bad address %q", s)
	}
	for i := 0; i+3 < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return net.IP(raw), uint16(port), nil
}

// parseProcNet parses one /proc/net/{tcp,tcp6,udp,udp6} file body. The inode of each
// socket is returned alongside so callers can map it to an owning PID.
func parseProcNet(proto string, sc *bufio.Scanner) (binds []hal.PortBinding, inodes []string) {
	first := true
	for sc.Scan() {
		if first { // header
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		lip, lport, err := parseProcNetAddr(f[1])
		if err != nil {
			continue
		}
		rip, rport, err := parseProcNetAddr(f[2])
		if err != nil {
			continue
		}
		state := tcpStates[strings.ToUpper(f[3])]
		if strings.HasPrefix(proto, "udp") {
			state = "" // UDP is connectionless; keep the raw socket without a TCP state
			if rport == 0 {
				state = "LISTEN"
			}
		}
		b := hal.PortBinding{Protocol: proto, LocalIP: lip.String(), LocalPort: lport, State: state}
		if rport != 0 || !rip.IsUnspecified() {
			b.RemoteIP, b.RemotePort = rip.String(), rport
		}
		binds = append(binds, b)
		inodes = append(inodes, f[9])
	}
	return
}

// socketOwners maps socket inode -> pid by reading /proc/<pid>/fd. Processes we are not
// allowed to inspect are skipped, so unprivileged runs only attribute their own sockets.
func socketOwners() map[string]uint32 {
	owners := map[string]uint32{}
	dirs, _ := filepath.Glob("/proc/[0-9]*/fd")
	for _, d := range dirs {
		pid, err := strconv.ParseUint(strings.Split(d, "/")[2], 10, 32)
		if err != nil {
			continue
		}
		ents, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range ents {
			l, err := os.Readlink(filepath.Join(d, e.Name()))
			if err == nil && strings.HasPrefix(l, "socket:[") {
				owners[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")] = uint32(pid)
			}
		}
	}
	return owners
}

func (*Provider) ListPorts(ctx context.Context) ([]hal.PortBinding, error) {
	owners := socketOwners()
	var out []hal.PortBinding
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, err := os.Open("/proc/net/" + proto)
		if err != nil {
			continue
		}
		binds, inodes := parseProcNet(proto, bufio.NewScanner(f))
		f.Close()
		for i := range binds {
			if pid, ok := owners[inodes[i]]; ok {
				binds[i].PID = pid
				if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
					binds[i].Process = strings.TrimSpace(string(b))
				}
			}
		}
		out = append(out, binds...)
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
	}
	return out, nil
}
