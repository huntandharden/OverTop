package events

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode/utf16"
)

// ProviderKind selects an ETW provider family beyond Kernel-Process.
//
// UNVERIFIED: the payload layouts below come from the public provider manifests and from
// memory of recorded traces, and were only exercised with synthetic buffers. Where the
// layout is uncertain the decoders extract the UTF-16 strings of the payload instead of
// trusting fixed offsets, so a layout drift degrades to an imperfect path rather than a
// crash. Treat every field as "to be confirmed on a real Windows machine".
type ProviderKind int

const (
	ProvProcess ProviderKind = iota
	ProvFile
	ProvRegistry
	ProvNetwork
	ProvDNS
)

// Provider GUIDs.
const (
	kernelFileGUID     = "{EDD08927-9CC4-4E65-B970-C2560FB5C289}"
	kernelRegistryGUID = "{70EB4F03-C1DE-4F73-A051-33D13D5413BD}"
	kernelNetworkGUID  = "{7DD42A49-5329-4832-8DFD-43D979153A88}"
	dnsClientGUID      = "{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}"
)

// ProviderSpec says which provider to enable with which keyword mask.
type ProviderSpec struct {
	Name     string
	Kind     ProviderKind
	GUID     string
	Keywords uint64
}

// Optional providers by the name used in OVERTOP_ETW_PROVIDERS (comma separated).
// "process" is always on. file, registry and image are high-volume, so they are opt-in.
var OptionalProviders = map[string]ProviderSpec{
	"network":  {"network", ProvNetwork, kernelNetworkGUID, 0x30},               // IPV4|IPV6
	"dns":      {"dns", ProvDNS, dnsClientGUID, 0},                              // all
	"file":     {"file", ProvFile, kernelFileGUID, 0x10 | 0x80 | 0x400 | 0x800}, // FILENAME|CREATE|DELETE_PATH|RENAME
	"registry": {"registry", ProvRegistry, kernelRegistryGUID, 0},               // all (very noisy)
}

// DefaultOptional is what runs when OVERTOP_ETW_PROVIDERS is unset.
var DefaultOptional = []string{"network", "dns"}

const imageKeyword = 0x40 // Kernel-Process WINEVENT_KEYWORD_IMAGE, enabled by the "image" option

// ParseProviderList turns "network,dns,file" into specs; unknown names are an error.
func ParseProviderList(list string) (specs []ProviderSpec, image bool, err error) {
	if strings.TrimSpace(list) == "" {
		list = strings.Join(DefaultOptional, ",")
	}
	for _, n := range strings.Split(list, ",") {
		n = strings.ToLower(strings.TrimSpace(n))
		switch {
		case n == "" || n == "none":
		case n == "image":
			image = true
		case OptionalProviders[n].GUID != "":
			specs = append(specs, OptionalProviders[n])
		default:
			return nil, false, fmt.Errorf("unknown ETW provider %q", n)
		}
	}
	return
}

// utf16Strings returns the printable UTF-16LE runs (at least 3 characters) of b, in order.
// Runs are found at every even offset so unknown fixed prefixes do not matter.
func utf16Strings(b []byte) []string {
	var out []string
	var cur []uint16
	flush := func() {
		if len(cur) >= 3 {
			out = append(out, string(utf16.Decode(cur)))
		}
		cur = cur[:0]
	}
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c >= 0x20 && c != 0x7f && !(c >= 0xd800 && c <= 0xdfff) && !(c >= 0x80 && c < 0xa0) {
			cur = append(cur, c)
			continue
		}
		flush()
	}
	flush()
	return out
}

func looksLikePath(s string) bool {
	return strings.ContainsAny(s, `\/`) || (len(s) > 2 && s[1] == ':')
}

// pickPath prefers the last path-like string (file names come after the fixed fields).
func pickPath(ss []string) string {
	for i := len(ss) - 1; i >= 0; i-- {
		if looksLikePath(ss[i]) {
			return ss[i]
		}
	}
	if len(ss) > 0 {
		return ss[len(ss)-1]
	}
	return ""
}

// ParseProviderEvent decodes one event of a non-process provider. pid and tid come from
// the ETW event header (the thread that performed the operation).
func ParseProviderEvent(kind ProviderKind, id uint16, data []byte, pid, tid uint32, now time.Time) (Event, bool) {
	ev := Event{Time: now, PID: pid, TID: tid}
	switch kind {
	case ProvFile:
		ops := map[uint16]string{12: "Create", 26: "Delete", 27: "Rename", 10: "NameCreate", 11: "NameDelete"}
		op, ok := ops[id]
		if !ok {
			return Event{}, false
		}
		p := pickPath(utf16Strings(data))
		if p == "" {
			return Event{}, false
		}
		ev.Kind, ev.Op, ev.Path = FileOp, op, p
	case ProvRegistry:
		ops := map[uint16]string{1: "CreateKey", 2: "OpenKey", 3: "DeleteKey", 5: "SetValue", 6: "DeleteValue"}
		op, ok := ops[id]
		if !ok {
			return Event{}, false
		}
		ss := utf16Strings(data)
		if len(ss) == 0 {
			return Event{}, false
		}
		ev.Kind, ev.Op, ev.Path = RegistryOp, op, ss[0]
		if (op == "SetValue" || op == "DeleteValue") && len(ss) > 1 {
			ev.Path += `\` + ss[1]
		}
	case ProvNetwork:
		// TCPv4 ConnectionAttempted (12) / ConnectionAccepted (15):
		// PID u32, size u32, daddr [4], saddr [4], dport u16 BE, sport u16 BE, ...
		if (id != 12 && id != 15) || len(data) < 20 {
			return Event{}, false
		}
		ev.Kind = NetConnect
		ev.Op = map[uint16]string{12: "Connect", 15: "Accept"}[id]
		if p := binary.LittleEndian.Uint32(data[0:]); p != 0 {
			ev.PID = p
		}
		d, s := net.IP(data[8:12]), net.IP(data[12:16])
		ev.Remote = fmt.Sprintf("%s:%d", d, binary.BigEndian.Uint16(data[16:]))
		ev.Local = fmt.Sprintf("%s:%d", s, binary.BigEndian.Uint16(data[18:]))
	case ProvDNS:
		// 3006 = query issued, 3008 = query completed; QueryName is the first string.
		if id != 3006 && id != 3008 {
			return Event{}, false
		}
		ss := utf16Strings(data)
		if len(ss) == 0 {
			return Event{}, false
		}
		ev.Kind, ev.Op, ev.Path = DNSQuery, map[uint16]string{3006: "Query", 3008: "Completed"}[id], ss[0]
	default:
		return Event{}, false
	}
	return ev, true
}

// ParseImageLoad decodes Kernel-Process ImageLoad (id 5); the image path is the last
// path-like string of the payload.
func ParseImageLoad(data []byte, pid, tid uint32, now time.Time) (Event, bool) {
	p := pickPath(utf16Strings(data))
	if p == "" {
		return Event{}, false
	}
	ev := Event{Time: now, Kind: ImageLoad, PID: pid, TID: tid, Op: "Load", Path: p}
	// Kernel-Process ImageLoad payload starts with ImageBase and ImageSize (pointer-sized,
	// 64-bit here). Layout taken from the provider manifest, unverified on a live host.
	if len(data) >= 16 {
		base, size := binary.LittleEndian.Uint64(data), binary.LittleEndian.Uint64(data[8:])
		if base != 0 && size != 0 && size < 1<<32 {
			ev.ImageBase, ev.ImageSize = base, size
		}
	}
	return ev, true
}
