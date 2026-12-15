//go:build !linux && !windows

package main

func threadSnapshot(pid uint32) map[uint32]threadCPU { return map[uint32]threadCPU{} }
