package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/reputation"
	"github.com/huntandharden/OverTop/internal/storage"
)

// cmdReputation implements `otop reputation <pid|path> [--online]`. Without --online nothing
// leaves the machine; with it only the SHA-256 is sent to VirusTotal (needs VT_API_KEY).
func cmdReputation(ctx context.Context, prov hal.Provider, store *storage.Store, args []string) {
	if len(args) < 1 {
		fatalf("usage: otop reputation <pid|path> [--online]")
	}
	target := args[0]
	if pid, err := strconv.ParseUint(target, 10, 32); err == nil {
		procs, err := prov.ListProcesses(ctx)
		if err != nil {
			fatalf("list processes: %v", err)
		}
		target = ""
		for _, p := range procs {
			if p.PID == uint32(pid) {
				target = p.ExePath
			}
		}
		if target == "" {
			fatalf("PID %d not found or its executable path is not visible", pid)
		}
	}
	sum, err := reputation.HashFile(target)
	if err != nil {
		fatalf("hash %s: %v", target, err)
	}
	first, isNew, err := store.NoteBinary(ctx, sum, target, time.Now())
	if err != nil {
		fatalf("record sighting: %v", err)
	}
	fmt.Printf("path       : %s\nsha256     : %s\n", target, sum)
	if isNew {
		fmt.Println("first seen : just now (new on this machine)")
	} else {
		fmt.Printf("first seen : %s\n", first.Format("2006-01-02 15:04:05"))
	}
	if len(args) > 1 && args[1] == "--online" {
		v, err := reputation.LookupVirusTotal(ctx, "https://www.virustotal.com", sum)
		if err != nil {
			fmt.Fprintf(os.Stderr, "online lookup failed: %v\n", err)
			return
		}
		if !v.Known {
			fmt.Println("VirusTotal : hash unknown (not evidence of safety)")
			return
		}
		fmt.Printf("VirusTotal : malicious=%d suspicious=%d harmless=%d undetected=%d\n", v.Malicious, v.Suspicious, v.Harmless, v.Undetected)
	}
}
