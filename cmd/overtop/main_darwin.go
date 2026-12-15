package main

import "runtime"

// AppKit must run on the original main thread, even after the engine starts.
func init() { runtime.LockOSThread() }
