package engine

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func FuzzReadFrame(f *testing.F) {
	var ok bytes.Buffer
	_ = writeFrame(&ok, IPCRequest{Command: CmdPing})
	f.Add(ok.Bytes())
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		var req IPCRequest
		_ = readFrame(bytes.NewReader(b), &req) // must never panic or allocate beyond the frame cap
	})
}

func TestReadFrameRejectsOversize(t *testing.T) {
	hdr := make([]byte, 4)
	binary.LittleEndian.PutUint32(hdr, maxIPCFrameBytes+1)
	var req IPCRequest
	if readFrame(bytes.NewReader(hdr), &req) == nil {
		t.Fatal("oversized frame accepted")
	}
	binary.LittleEndian.PutUint32(hdr, 0)
	if readFrame(bytes.NewReader(hdr), &req) == nil {
		t.Fatal("zero-length frame accepted")
	}
}
