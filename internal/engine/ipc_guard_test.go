package engine

import "testing"

func TestGuardIPC(t *testing.T) {
	called := 0
	h := func(IPCRequest) IPCResponse { called++; return IPCResponse{OK: true} }

	untrusted := guardIPC(false, h)
	for _, c := range []IPCCommand{CmdSetDryRun, CmdReloadConfig} {
		if r := untrusted(IPCRequest{Command: c}); r.OK || called != 0 {
			t.Fatalf("untrusted %s was allowed", c)
		}
	}
	for _, c := range []IPCCommand{CmdPing, CmdGetStatus, CmdGetSnapshot, CmdListEvents, CmdQuerySpikes} {
		if r := untrusted(IPCRequest{Command: c}); !r.OK {
			t.Fatalf("read-only %s denied", c)
		}
	}
	if r := guardIPC(true, h)(IPCRequest{Command: CmdSetDryRun}); !r.OK {
		t.Fatal("trusted peer denied")
	}
}
