// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build darwin || linux

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"nimbleterminal.dev/ntconfine/pkg/confine"
	"nimbleterminal.dev/ntconfine/profile"
)

func read(path string) (profile.Profile, error) {
	var p profile.Profile
	f, e := os.Open(path)
	if e != nil {
		return p, e
	}
	defer func() { _ = f.Close() }()
	return p, profile.Decode(f, &p)
}
func execute(args []string) (any, error) {
	if len(args) == 0 {
		return nil, errors.New("expected compare, request, run, probe, minimize or check")
	}
	set := flag.NewFlagSet(args[0], flag.ContinueOnError)
	set.SetOutput(os.Stderr)
	suite := set.String("suite", "", "trusted suite JSON")
	file := set.String("profile", "", "proposed profile JSON")
	baseline := set.String("baseline", "", "baseline profile for compare")
	approval := set.String("approval", "", "trusted approval JSON")
	if err := set.Parse(args[1:]); err != nil {
		return nil, err
	}
	if set.NArg() != 0 {
		return nil, errors.New("unexpected positional arguments")
	}
	s, e := profile.OpenSession(*suite)
	if e != nil {
		return nil, e
	}
	p, e := read(*file)
	if e != nil {
		return nil, e
	}
	switch args[0] {
	case "request":
		return s.Request(p)
	case "compare":
		base, e := read(*baseline)
		if e != nil {
			return nil, e
		}
		a, e := s.Request(base)
		if e != nil {
			return nil, e
		}
		b, e := s.Request(p)
		if e != nil {
			return nil, e
		}
		r, e := profile.Compare(a.Policy, b.Policy)
		return map[string]profile.Relation{"relation": r}, e
	case "run", "probe", "minimize", "check":
		return s.Evaluate(args[0], *approval, p)
	default:
		return nil, fmt.Errorf("unknown command %q", args[0])
	}
}
func main() {
	result, err := execute(os.Args[1:])
	enc := json.NewEncoder(os.Stdout)
	if err != nil {
		msg := err.Error()
		if len(msg) > 4096 {
			msg = msg[:4096]
		}
		_ = enc.Encode(map[string]any{"error": confine.SanitizeTerminalText(msg), "result": result})
		os.Exit(1)
	}
	if enc.Encode(result) != nil {
		os.Exit(1)
	}
}
