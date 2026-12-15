package service

import (
	"errors"
	"github.com/huntandharden/OverTop/internal/engine"
)

var errNoService = errors.New("Linux portable build does not install a service")

func RunHost(*engine.Engine) error                 { return errNoService }
func Install(string) error                         { return errNoService }
func Uninstall() error                             { return errNoService }
func Status() (bool, string)                       { return false, "unavailable" }
func SetTaskManagerReplacement(bool, string) error { return errNoService }
func TaskManagerReplacementStatus() (bool, string) { return false, "" }
