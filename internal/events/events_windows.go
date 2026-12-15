//go:build windows

package events

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Hand-written ETW bindings (no driver, no cgo). Struct layouts follow evntrace.h /
// evntcons.h for 64-bit Windows. THIS FILE WAS ONLY CROSS-COMPILED: it has not been run
// against a live ETW session, so struct sizes and offsets need a real-machine check.

const (
	sessionName            = "OverTop-Procmon"
	wnodeFlagTracedGUID    = 0x00020000
	eventTraceRealTimeMode = 0x00000100
	processTraceModeRT     = 0x00000100
	processTraceModeRecord = 0x10000000
	eventControlEnable     = 1
	traceControlStop       = 1
	traceLevelInformation  = 4
	errorAlreadyExists     = 183
	traceStopGrace         = 3 * time.Second
)

type wnodeHeader struct {
	BufferSize    uint32
	ProviderID    uint32
	HistoricalCtx uint64
	TimeStamp     int64
	GUID          windows.GUID
	ClientContext uint32
	Flags         uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type eventTraceLogfile struct {
	LogFileName       *uint16
	LoggerName        *uint16
	CurrentTime       int64
	BuffersRead       uint32
	ProcessTraceMode  uint32
	CurrentEvent      [88]byte
	LogfileHeader     [272]byte
	BufferCallback    uintptr
	BufferSize        uint32
	Filled            uint32
	EventsLost        uint32
	EventRecordCallbk uintptr
	IsKernelTrace     uint32
	Context           uintptr
}

type eventDescriptor struct {
	ID      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

type eventHeader struct {
	Size          uint16
	HeaderType    uint16
	Flags         uint16
	EventProperty uint16
	ThreadID      uint32
	ProcessID     uint32
	TimeStamp     int64
	ProviderID    windows.GUID
	Descriptor    eventDescriptor
	ProcessorTime uint64
	ActivityID    windows.GUID
}

type eventRecord struct {
	Header            eventHeader
	BufferContext     [4]byte
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      unsafe.Pointer
	UserData          unsafe.Pointer
	UserContext       unsafe.Pointer
}

var (
	advapi                = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW       = advapi.NewProc("StartTraceW")
	procControlTraceW     = advapi.NewProc("ControlTraceW")
	procEnableTraceEx2    = advapi.NewProc("EnableTraceEx2")
	procOpenTraceW        = advapi.NewProc("OpenTraceW")
	procProcessTrace      = advapi.NewProc("ProcessTrace")
	procCloseTrace        = advapi.NewProc("CloseTrace")
	invalidProcessTraceHd = ^uint64(0)
)

// enableParameters mirrors ENABLE_TRACE_PARAMETERS (version 2) used to request stack traces.
type enableParameters struct {
	Version         uint32
	EnableProperty  uint32
	ControlFlags    uint32
	SourceID        windows.GUID
	EnableFilterDsc uintptr
	FilterDescCount uint32
}

const (
	enablePropertyStackTrace = 0x4  // EVENT_ENABLE_PROPERTY_STACK_TRACE
	extTypeStackTrace64      = 0x1C // EVENT_HEADER_EXT_TYPE_STACK_TRACE64
)

// extItem mirrors EVENT_HEADER_EXTENDED_DATA_ITEM.
type extItem struct {
	Reserved1 uint16
	ExtType   uint16
	Linkage   uint16
	DataSize  uint16
	DataPtr   unsafe.Pointer
}

// stackOf returns the STACK_TRACE64 frames attached to rec, if any.
func stackOf(rec *eventRecord) []uint64 {
	if rec.ExtendedDataCount == 0 || rec.ExtendedData == nil {
		return nil
	}
	items := unsafe.Slice((*extItem)(rec.ExtendedData), int(rec.ExtendedDataCount))
	for _, it := range items {
		if it.ExtType == extTypeStackTrace64 && it.DataPtr != nil && it.DataSize >= 16 {
			return ParseStackExt(append([]byte(nil), unsafe.Slice((*byte)(it.DataPtr), int(it.DataSize))...))
		}
	}
	return nil
}

type etwCollector struct{}

func newCollector() (Collector, error) { return etwCollector{}, nil }

func (etwCollector) Name() string { return "windows-etw" }

func newProps(name string) ([]byte, *eventTraceProperties) {
	nameLen := (len(name) + 1) * 2
	buf := make([]byte, int(unsafe.Sizeof(eventTraceProperties{}))+nameLen)
	p := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	p.Wnode.BufferSize = uint32(len(buf))
	p.Wnode.Flags = wnodeFlagTracedGUID
	p.Wnode.ClientContext = 1 // QueryPerformanceCounter timestamps
	p.LogFileMode = eventTraceRealTimeMode
	p.LoggerNameOffset = uint32(unsafe.Sizeof(eventTraceProperties{}))
	u, _ := windows.UTF16FromString(name)
	for i, c := range u {
		off := int(p.LoggerNameOffset) + i*2
		buf[off], buf[off+1] = byte(c), byte(c>>8)
	}
	return buf, p
}

func stopSession(handle uint64, namePtr *uint16) {
	buf, p := newProps(sessionName)
	procControlTraceW.Call(uintptr(handle), uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(p)), traceControlStop)
	runtime.KeepAlive(buf)
}

// Run starts a real-time ETW session with the Microsoft-Windows-Kernel-Process provider.
// Administrator rights (or membership of Performance Log Users) are required.
func (etwCollector) Run(ctx context.Context, ready func(), emit func(Event)) error {
	namePtr, _ := windows.UTF16PtrFromString(sessionName)
	guid, err := windows.GUIDFromString(kernelProcessGUID)
	if err != nil {
		return err
	}
	specs, withImage, err := ParseProviderList(os.Getenv("OVERTOP_ETW_PROVIDERS"))
	if err != nil {
		return err
	}

	var handle uint64
	buf, props := newProps(sessionName)
	r, _, _ := procStartTraceW.Call(uintptr(unsafe.Pointer(&handle)), uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(props)))
	if r == errorAlreadyExists { // a stale session from a crashed run
		stopSession(0, namePtr)
		buf, props = newProps(sessionName)
		r, _, _ = procStartTraceW.Call(uintptr(unsafe.Pointer(&handle)), uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(props)))
	}
	if r != 0 {
		return fmt.Errorf("StartTrace failed (administrator rights required): code %d", r)
	}
	runtime.KeepAlive(buf)
	defer stopSession(handle, namePtr)

	wantStacks := os.Getenv("OVERTOP_ETW_STACKS") == "1" // opt-in: stack capture costs CPU
	var params uintptr
	if wantStacks {
		ep := &enableParameters{Version: 2, EnableProperty: enablePropertyStackTrace}
		params = uintptr(unsafe.Pointer(ep))
		defer runtime.KeepAlive(ep)
		withImage = true // image-load events give the module list used to resolve addresses
	}
	procKeywords := uint64(etwKeywordProcess)
	if withImage {
		procKeywords |= imageKeyword
	}
	r, _, _ = procEnableTraceEx2.Call(uintptr(handle), uintptr(unsafe.Pointer(&guid)), eventControlEnable,
		traceLevelInformation, uintptr(procKeywords), 0, 0, params)
	if r != 0 {
		return fmt.Errorf("EnableTraceEx2 failed: code %d", r)
	}
	// Optional providers: a failure to enable one is not fatal, process events still flow.
	kinds := map[windows.GUID]ProviderKind{}
	for _, sp := range specs {
		g, gerr := windows.GUIDFromString(sp.GUID)
		if gerr != nil {
			continue
		}
		if rr, _, _ := procEnableTraceEx2.Call(uintptr(handle), uintptr(unsafe.Pointer(&g)), eventControlEnable,
			traceLevelInformation, uintptr(sp.Keywords), 0, 0, params); rr == 0 {
			kinds[g] = sp.Kind
		}
	}

	images := map[uint32]string{}
	mods := NewModuleMap()
	var sym func(pid uint32, addr uint64) string
	if wantStacks && os.Getenv("OVERTOP_SYMBOLS") == "1" {
		sym = newSymbolizer(mods)
	}
	emitStack := func(rec *eventRecord, ev Event) {
		if wantStacks {
			if fr := stackOf(rec); len(fr) > 0 {
				ev.Stack = mods.FormatStack(ev.PID, fr, sym)
			}
		}
		emit(ev)
	}
	cb := syscall.NewCallback(func(rec *eventRecord) uintptr {
		if rec == nil || rec.UserData == nil || rec.UserDataLength == 0 {
			return 0
		}
		// UserData points into ETW's buffer, valid only during this callback: copy out.
		data := make([]byte, rec.UserDataLength)
		copy(data, unsafe.Slice((*byte)(rec.UserData), int(rec.UserDataLength)))
		if kind, other := kinds[rec.Header.ProviderID]; other {
			if ev, ok := ParseProviderEvent(kind, rec.Header.Descriptor.ID, data, rec.Header.ProcessID, rec.Header.ThreadID, time.Now()); ok {
				ev.Image = images[ev.PID]
				emitStack(rec, ev)
			}
			return 0
		}
		if rec.Header.Descriptor.ID == etwImageLoadID {
			if ev, ok := ParseImageLoad(data, rec.Header.ProcessID, rec.Header.ThreadID, time.Now()); ok {
				mods.Add(ev.PID, ev.ImageBase, ev.ImageSize, ev.Path)
				ev.Image = images[ev.PID]
				emitStack(rec, ev)
			}
			return 0
		}
		ev, ok := parseKernelProcess(rec.Header.Descriptor.ID, data)
		if !ok {
			return 0
		}
		switch ev.Kind {
		case ProcessStart:
			images[ev.PID] = ev.Image
		case ProcessExit:
			mods.Remove(ev.PID)
			ev.Image = images[ev.PID]
			delete(images, ev.PID)
		}
		emitStack(rec, ev)
		return 0
	})

	lf := &eventTraceLogfile{LoggerName: namePtr, ProcessTraceMode: processTraceModeRT | processTraceModeRecord, EventRecordCallbk: cb}
	h, _, _ := procOpenTraceW.Call(uintptr(unsafe.Pointer(lf)))
	if uint64(h) == invalidProcessTraceHd {
		return fmt.Errorf("OpenTrace failed")
	}
	traceHandle := uint64(h)
	defer procCloseTrace.Call(uintptr(traceHandle))

	// ProcessTrace blocks until the session ends. Stopping the session and closing the
	// trace handle both ask it to return; if it still does not (a callback stuck in the
	// OS), Run gives up after traceStopGrace so that callers waiting for Run never hang.
	finished := make(chan uintptr, 1)
	go func() {
		rr, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&traceHandle)), 1, 0, 0)
		runtime.KeepAlive(lf)
		finished <- rr
	}()
	ready()
	select {
	case r = <-finished:
	case <-ctx.Done():
		stopSession(handle, namePtr)
		procCloseTrace.Call(uintptr(traceHandle))
		select {
		case <-finished:
		case <-time.After(traceStopGrace):
		}
		return nil
	}
	if ctx.Err() != nil {
		return nil
	}
	return fmt.Errorf("ProcessTrace ended unexpectedly: code %d", r)
}
