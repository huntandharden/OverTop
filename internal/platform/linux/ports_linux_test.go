package linux

import (
	"bufio"
	"strings"
	"testing"
)

func TestParseProcNetAddr(t *testing.T) {
	ip, port, err := parseProcNetAddr("0100007F:0050")
	if err != nil || ip.String() != "127.0.0.1" || port != 80 {
		t.Fatalf("v4: %v %d %v", ip, port, err)
	}
	ip, port, err = parseProcNetAddr("00000000000000000000000001000000:01BB")
	if err != nil || ip.String() != "::1" || port != 443 {
		t.Fatalf("v6: %v %d %v", ip, port, err)
	}
	for _, bad := range []string{"", "zz:1", "0100007F", "0100007F:ZZZZ", "01:0050"} {
		if _, _, err := parseProcNetAddr(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestParseProcNet(t *testing.T) {
	body := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0
   1: 0100007F:D2F0 0100007F:0050 01 00000000:00000000 00:00000000 00000000  1000        0 67890 1 0
   garbage
`
	b, inodes := parseProcNet("tcp", bufio.NewScanner(strings.NewReader(body)))
	if len(b) != 2 || inodes[0] != "12345" || b[0].State != "LISTEN" || b[0].LocalPort != 80 || b[0].RemoteIP != "" {
		t.Fatalf("listen row: %+v", b)
	}
	if b[1].State != "ESTABLISHED" || b[1].RemotePort != 80 || b[1].RemoteIP != "127.0.0.1" {
		t.Fatalf("established row: %+v", b[1])
	}
}

func TestParseCronLine(t *testing.T) {
	if _, ok := parseCronLine("# c"); ok {
		t.Fatal("comment parsed")
	}
	if _, ok := parseCronLine("PATH=/bin"); ok {
		t.Fatal("env parsed")
	}
	j, ok := parseCronLine("*/5 * * * * root /usr/bin/x --a")
	if !ok || j.Author != "root" || j.Trigger != "*/5 * * * *" || j.Command != "/usr/bin/x --a" {
		t.Fatalf("%+v", j)
	}
	j, ok = parseCronLine("@reboot root /opt/y")
	if !ok || j.Trigger != "@reboot" || j.Command != "/opt/y" {
		t.Fatalf("%+v", j)
	}
}

func TestControlRefusals(t *testing.T) {
	p := &Provider{}
	for _, pid := range []uint32{0, 1} {
		if p.KillProcess(pid, false) == nil || p.SuspendProcess(pid) == nil {
			t.Fatalf("pid %d accepted", pid)
		}
	}
}
