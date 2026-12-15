//go:build windows

package windows

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
	"unsafe"

	"github.com/huntandharden/OverTop/internal/gpuproc"
	"golang.org/x/sys/windows"
)

var (
	modPdh                       = windows.NewLazySystemDLL("pdh.dll")
	procPdhOpenQueryW            = modPdh.NewProc("PdhOpenQueryW")
	procPdhAddEnglishCounterW    = modPdh.NewProc("PdhAddEnglishCounterW")
	procPdhCollectQueryData      = modPdh.NewProc("PdhCollectQueryData")
	procPdhGetFormattedCtrArrayW = modPdh.NewProc("PdhGetFormattedCounterArrayW")
	procPdhCloseQuery            = modPdh.NewProc("PdhCloseQuery")
)

const (
	pdhFmtDouble = 0x00000200
	pdhMoreData  = 0x800007D2
	pdhNoData    = 0x800007D5
)

// pdhItem mirrors PDH_FMT_COUNTERVALUE_ITEM_W for a double value.
type pdhItem struct {
	Name   *uint16
	Status uint32
	_      uint32
	Value  float64
}

// gpuQuery keeps one PDH query open between calls so utilization (a rate counter)
// has a delta to work from. It is closed when it has not been used for a while.
type gpuQuery struct {
	mu       sync.Mutex
	query    uintptr
	counters [3]uintptr // engine utilization, dedicated memory, shared memory
	last     time.Time
}

var gpuQ gpuQuery

var gpuCounterPaths = [3]string{
	`\GPU Engine(*)\Utilization Percentage`,
	`\GPU Process Memory(*)\Dedicated Usage`,
	`\GPU Process Memory(*)\Shared Usage`,
}

func pdhErr(op string, r uintptr) error { return fmt.Errorf("%s: PDH status 0x%08X", op, uint32(r)) }

func (q *gpuQuery) closeLocked() {
	if q.query != 0 {
		procPdhCloseQuery.Call(q.query)
	}
	q.query, q.counters = 0, [3]uintptr{}
}

func (q *gpuQuery) openLocked() error {
	if r, _, _ := procPdhOpenQueryW.Call(0, 0, uintptr(unsafe.Pointer(&q.query))); r != 0 {
		q.query = 0
		return pdhErr("PdhOpenQuery", r)
	}
	for i, path := range gpuCounterPaths {
		p, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return err
		}
		if r, _, _ := procPdhAddEnglishCounterW.Call(q.query, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&q.counters[i]))); r != 0 {
			q.closeLocked()
			return pdhErr("PdhAddEnglishCounter "+path, r) // counter set missing on old Windows / no WDDM 2.0 GPU
		}
	}
	if r, _, _ := procPdhCollectQueryData.Call(q.query); r != 0 {
		q.closeLocked()
		return pdhErr("PdhCollectQueryData", r)
	}
	return nil
}

func readCounterArray(counter uintptr) ([]gpuproc.Instance, error) {
	var size, count uint32
	r, _, _ := procPdhGetFormattedCtrArrayW.Call(counter, pdhFmtDouble, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&count)), 0)
	if uint32(r) == pdhNoData || (uint32(r) == pdhMoreData && size == 0) {
		return nil, nil
	}
	if uint32(r) != pdhMoreData {
		return nil, pdhErr("PdhGetFormattedCounterArray(size)", r)
	}
	buf := make([]byte, size)
	r, _, _ = procPdhGetFormattedCtrArrayW.Call(counter, pdhFmtDouble, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&buf[0])))
	if r != 0 {
		return nil, pdhErr("PdhGetFormattedCounterArray", r)
	}
	itemSize := unsafe.Sizeof(pdhItem{})
	if uintptr(count)*itemSize > uintptr(len(buf)) {
		return nil, errors.New("PDH returned an inconsistent item count")
	}
	out := make([]gpuproc.Instance, 0, count)
	for i := uint32(0); i < count; i++ {
		it := (*pdhItem)(unsafe.Pointer(&buf[uintptr(i)*itemSize]))
		if it.Name == nil || it.Status != 0 && it.Status != 1 { // 0 = CSTATUS_VALID_DATA, 1 = CSTATUS_NEW_DATA
			continue
		}
		out = append(out, gpuproc.Instance{Name: windows.UTF16PtrToString(it.Name), Value: it.Value})
	}
	return out, nil
}

// ProcessGPU implements hal.ProcessGPUProvider with the same counters Task Manager uses.
func (p *Provider) ProcessGPU(ctx context.Context) ([]gpuproc.Proc, error) {
	q := &gpuQ
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.query != 0 && time.Since(q.last) > 10*time.Second {
		q.closeLocked() // stale delta; start over
	}
	if q.query == 0 {
		if err := q.openLocked(); err != nil {
			return nil, err
		}
		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if r, _, _ := procPdhCollectQueryData.Call(q.query); r != 0 {
		q.closeLocked()
		return nil, pdhErr("PdhCollectQueryData", r)
	}
	q.last = time.Now()
	var res [3][]gpuproc.Instance
	for i, c := range q.counters {
		v, err := readCounterArray(c)
		if err != nil {
			return nil, err
		}
		res[i] = v
	}
	return gpuproc.Aggregate(res[0], res[1], res[2]), nil
}
