package linux

import (
	"context"
	"errors"
	"github.com/huntandharden/OverTop/internal/hal"
)

// Do not simulate successful actions or fabricate data for unsupported operations.
var errUnavailable = errors.New("Linux portable build: operation unavailable")

func (*Provider) SetStartupItemEnabled(id string, enabled bool) error { return errUnavailable }
func (*Provider) ControlService(name string, action string) error     { return errUnavailable }
func (*Provider) ListInstalledApps(ctx context.Context) ([]hal.InstalledApp, error) {
	return nil, errUnavailable
}
func (*Provider) VerifyFileSignature(filePath string) hal.SignatureInfo {
	return hal.SignatureInfo{Status: "unknown"}
}
func (*Provider) FindHandlesAndDLLs(ctx context.Context, query string) ([]hal.HandleSearchMatch, error) {
	return nil, errUnavailable
}
func (*Provider) CloseRemoteHandle(pid uint32, handleHex string) error { return errUnavailable }
func (*Provider) ScanProcessStrings(ctx context.Context, pid uint32, minLen int, filter string, limit int) ([]hal.MemoryStringMatch, error) {
	return nil, errUnavailable
}
func (*Provider) ReadProcessMemoryHex(pid uint32, addressHex string, length int) (*hal.MemoryHexDump, error) {
	return nil, errUnavailable
}
func (*Provider) SuspendThread(tid uint32) error { return errUnavailable }
func (*Provider) ResumeThread(tid uint32) error  { return errUnavailable }
func (*Provider) SetProcessPrivilege(pid uint32, privilegeName string, enabled bool) error {
	return errUnavailable
}
func (*Provider) ListUserSessions(ctx context.Context) ([]hal.UserSession, error) {
	return nil, errUnavailable
}
func (*Provider) FlushDNSCache() error                           { return errUnavailable }
func (*Provider) SetKeepAwake(enabled bool) error                { return errUnavailable }
func (*Provider) SetEcoMode(pid uint32, enabled bool) error      { return errUnavailable }
func (*Provider) SetAffinity(pid uint32, coreMask uint64) error  { return errUnavailable }
func (*Provider) SetCPUCap(pid uint32, maxPercent float64) error { return errUnavailable }
func (*Provider) ClearCPUCap(pid uint32) error                   { return errUnavailable }
func (*Provider) TrimWorkingSet(pid uint32) error                { return errUnavailable }
