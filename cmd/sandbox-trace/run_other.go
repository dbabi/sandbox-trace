//go:build !linux

package main

import "errors"

const shimArg = "__sandbox-trace-shim"

func shim([]string) error { return errors.New("tracing needs Linux") }

func runCmd([]string) error { return errors.New("run needs Linux; use analyze for recorded captures") }
