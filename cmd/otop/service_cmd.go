package main

import (
	"fmt"
	"strings"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/engine"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/service"
	"github.com/huntandharden/OverTop/internal/storage"
)

func cmdServiceHost(env *portable.Environment, cfg portable.Config, sampler *core.Sampler, store *storage.Store, args []string) {
	sub := "status"
	if len(args) > 0 {
		sub = strings.ToLower(args[0])
	}

	switch sub {
	case "status":
		installed, st := service.Status()
		fmt.Printf("Optional Background Service : installed=%v | state=%s\n", installed, st)
		fmt.Printf("Current Runtime Mode        : %s (OverTop works 100%% portably without installing this service)\n", env.Mode)

	case "install":
		if err := service.Install(""); err != nil {
			fatalf("install service: %v", err)
		}
		fmt.Println("Installed and started OverTop optional background service.")

	case "uninstall", "remove":
		if err := service.Uninstall(); err != nil {
			fatalf("uninstall service: %v", err)
		}
		fmt.Println("Uninstalled OverTop background service.")

	case "run":
		eng := engine.New(env, cfg, sampler, store)
		if err := service.RunHost(eng); err != nil {
			fatalf("service host error: %v", err)
		}

	default:
		fatalf("unknown service subcommand %q (expected: status, install, uninstall, run)", sub)
	}
}

func cmdIntegration(args []string) {
	if len(args) < 1 || strings.ToLower(args[0]) != "taskmgr" {
		fatalf("usage: otop integration taskmgr <status|enable|disable>")
	}
	action := "status"
	if len(args) >= 2 {
		action = strings.ToLower(args[1])
	}

	switch action {
	case "status":
		enabled, target := service.TaskManagerReplacementStatus()
		fmt.Printf("Task Manager (Ctrl+Shift+Esc) Replacement: enabled=%v", enabled)
		if target != "" {
			fmt.Printf(" -> %s", target)
		}
		fmt.Println()
	case "enable":
		if err := service.SetTaskManagerReplacement(true, ""); err != nil {
			fatalf("enable Task Manager hook: %v", err)
		}
		fmt.Println("Enabled OverTop as Ctrl+Shift+Esc Task Manager handler.")
	case "disable":
		if err := service.SetTaskManagerReplacement(false, ""); err != nil {
			fatalf("disable Task Manager hook: %v", err)
		}
		fmt.Println("Restored default Windows Task Manager.")
	default:
		fatalf("unknown integration action %q (expected: status, enable, disable)", action)
	}
}
