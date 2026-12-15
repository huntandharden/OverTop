package engine

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/policy"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/storage"
)

// IPCCommand enumerates local RPC operations between CLI/GUI and an active OverTop Engine.
type IPCCommand string

const (
	CmdPing         IPCCommand = "ping"
	CmdGetStatus    IPCCommand = "get_status"
	CmdGetSnapshot  IPCCommand = "get_snapshot"
	CmdListEvents   IPCCommand = "list_events"
	CmdQuerySpikes  IPCCommand = "query_spikes"
	CmdSetDryRun    IPCCommand = "set_dry_run"
	CmdReloadConfig IPCCommand = "reload_config"
)

// mutating reports whether a command changes engine behavior (as opposed to reading state).
func (c IPCCommand) mutating() bool {
	return c == CmdSetDryRun || c == CmdReloadConfig
}

// guardIPC refuses mutating commands from peers that are not trusted (for example a
// standard user talking to the SYSTEM service). Read-only commands pass through.
func guardIPC(trusted bool, next func(IPCRequest) IPCResponse) func(IPCRequest) IPCResponse {
	if trusted {
		return next
	}
	return func(r IPCRequest) IPCResponse {
		if r.Command.mutating() {
			return IPCResponse{OK: false, Error: "administrator rights required for this command"}
		}
		return next(r)
	}
}

type IPCRequest struct {
	Command       IPCCommand `json:"command"`
	Limit         int        `json:"limit,omitempty"`
	DryRun        bool       `json:"dry_run,omitempty"`
	SpikeCenterMs int64      `json:"spike_center_ms,omitempty"`
	SpikeWindowMs int64      `json:"spike_window_ms,omitempty"`
}

type IPCResponse struct {
	OK       bool                    `json:"ok"`
	Error    string                  `json:"error,omitempty"`
	Status   *RuntimeStatus          `json:"status,omitempty"`
	Snapshot *core.WorkspaceSnapshot `json:"snapshot,omitempty"`
	Events   []storage.GovernorEvent `json:"events,omitempty"`
	Culprits []storage.SpikeCulprit  `json:"culprits,omitempty"`
}

// RuntimeStatus summarizes live Governor & Engine health for CLI and GUI status indicators.
type RuntimeStatus struct {
	Running            bool                         `json:"running"`
	Mode               portable.ExecutionMode       `json:"mode"`
	Backend            string                       `json:"backend"`
	PID                int                          `json:"pid"`
	StartedAt          time.Time                    `json:"started_at"`
	PendingRestores    int                          `json:"pending_restores"`
	GovernorEnabled    bool                         `json:"governor_enabled"`
	DryRun             bool                         `json:"dry_run"`
	SamplesCollected   uint64                       `json:"samples_collected"`
	DecisionsSimulated uint64                       `json:"decisions_simulated"`
	DecisionsEnforced  uint64                       `json:"decisions_enforced"`
	ActionErrors       uint64                       `json:"action_errors"`
	Rescue             policy.RescueStatus          `json:"rescue"`
	ActiveManaged      []policy.ManagedProcessState `json:"active_managed"`
}

const maxIPCFrameBytes = 16 * 1024 * 1024

func writeFrame(w io.Writer, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func readFrame(r io.Reader, dst any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	size := binary.LittleEndian.Uint32(hdr[:])
	if size == 0 || size > maxIPCFrameBytes {
		return fmt.Errorf("invalid IPC frame length %d", size)
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, dst)
}

// CallIPC sends a single request to a local OverTop Named Pipe (Windows) or Unix Socket (macOS).
func CallIPC(addr string, req IPCRequest, timeout time.Duration) (*IPCResponse, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	conn, err := dialLocalIPC(addr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := writeFrame(conn, req); err != nil {
		return nil, err
	}
	var resp IPCResponse
	if err := readFrame(conn, &resp); err != nil {
		return nil, err
	}
	if !resp.OK && resp.Error != "" {
		return &resp, fmt.Errorf("%s", resp.Error)
	}
	return &resp, nil
}
