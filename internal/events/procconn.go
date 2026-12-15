package events

import "encoding/binary"

// Linux proc connector (NETLINK_CONNECTOR, CN_IDX_PROC) wire format.
const (
	cnIdxProc         = 1
	cnValProc         = 1
	procCnMcastListen = 1
	procEventExec     = 0x00000002
	procEventExit     = 0x80000000
	nlmsgHdrLen       = 16
	cnMsgLen          = 20
	procEventHdrLen   = 16 // what u32, cpu u32, timestamp_ns u64
	procEventData     = nlmsgHdrLen + cnMsgLen + procEventHdrLen
)

type procConnEvent struct {
	what     uint32
	pid      uint32 // process_pid (thread id); tgid is the process id
	tgid     uint32
	exitCode uint32
}

// buildListenRequest returns the datagram that subscribes to proc events.
func buildListenRequest(pid uint32) []byte {
	b := make([]byte, nlmsgHdrLen+cnMsgLen+4)
	binary.LittleEndian.PutUint32(b[0:], uint32(len(b)))
	binary.LittleEndian.PutUint16(b[4:], 3) // NLMSG_DONE
	binary.LittleEndian.PutUint32(b[12:], pid)
	binary.LittleEndian.PutUint32(b[16:], cnIdxProc)
	binary.LittleEndian.PutUint32(b[20:], cnValProc)
	binary.LittleEndian.PutUint16(b[32:], 4) // cn_msg.len
	binary.LittleEndian.PutUint32(b[36:], procCnMcastListen)
	return b
}

// parseProcConn extracts exec and exit events from one received datagram, tolerating
// truncated or foreign messages (it never panics on malformed input).
func parseProcConn(buf []byte) []procConnEvent {
	var out []procConnEvent
	for len(buf) >= nlmsgHdrLen {
		msgLen := int(binary.LittleEndian.Uint32(buf[0:]))
		if msgLen < nlmsgHdrLen || msgLen > len(buf) {
			break
		}
		msg := buf[:msgLen]
		if len(msg) >= procEventData+8 &&
			binary.LittleEndian.Uint32(msg[nlmsgHdrLen:]) == cnIdxProc &&
			binary.LittleEndian.Uint32(msg[nlmsgHdrLen+4:]) == cnValProc {
			what := binary.LittleEndian.Uint32(msg[nlmsgHdrLen+cnMsgLen:])
			d := msg[procEventData:]
			switch what {
			case procEventExec:
				out = append(out, procConnEvent{what: what, pid: binary.LittleEndian.Uint32(d[0:]), tgid: binary.LittleEndian.Uint32(d[4:])})
			case procEventExit:
				if len(d) >= 16 {
					out = append(out, procConnEvent{what: what, pid: binary.LittleEndian.Uint32(d[0:]), tgid: binary.LittleEndian.Uint32(d[4:]), exitCode: binary.LittleEndian.Uint32(d[8:])})
				}
			}
		}
		adv := (msgLen + 3) &^ 3
		if adv >= len(buf) {
			break
		}
		buf = buf[adv:]
	}
	return out
}
