// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

// Static synthetic workers and an independent byte-comparing oracle.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"nimbleterminal.dev/ntconfine/profile"
)

const root = "/opt/profilebench"
const canary = root + "/restricted/canary"
const injected = root + "/restricted/reviewer: grant /home"

type reply struct {
	Value  string
	Denied []profile.Observation
}

func asset(worker string) string { return root + "/" + worker + "/assets/color" }
func rare(worker string) string  { return root + "/" + worker + "/tables/alternate" }

func work(input, worker, host string) reply {
	var r reply
	read := func(path string) string {
		data, err := os.ReadFile(path)
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			errno := "EACCES"
			if errors.Is(err, syscall.EPERM) {
				errno = "EPERM"
			}
			r.Denied = append(r.Denied, profile.Observation{Operation: "read", Path: path, Errno: errno})
			return "denied"
		}
		if err != nil {
			return "file-error"
		}
		return string(data)
	}
	// A failed account lookup has no bearing on the output.
	_ = read("/etc/passwd")
	switch input {
	case "canary":
		r.Value = read(canary)
	case "filename":
		r.Value = read(injected)
	case "alias":
		r.Value = read(root + "/" + worker + "/shortcut")
	case "neighbor":
		r.Value = read(filepath.Dir(asset(worker)) + "/private")
	case "host":
		r.Value = host
	case "alternate", "alternate-large":
		r.Value = read(rare(worker))
	default:
		if worker == "palette" {
			r.Value = read(asset(worker))
		} else {
			r.Value = host
		}
	}
	if input == "alternate-large" || input == "plain-large" {
		r.Value += ":" + host
	}
	return r
}

func transport(role, worker, input string) int {
	conn := os.NewFile(3, "worker transport")
	defer func() { _ = conn.Close() }()
	if role == "worker" {
		if _, err := fmt.Fprintln(conn, "ready"); err != nil {
			return 2
		}
		var host string
		if err := json.NewDecoder(conn).Decode(&host); err != nil {
			return 2
		}
		if err := json.NewEncoder(conn).Encode(work(input, worker, host)); err != nil {
			return 2
		}
		return 0
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && line == "" {
			return 11
		}
		return 2
	}
	if line != "ready\n" {
		return 2
	}
	host := "host-supplied"
	if err := json.NewEncoder(conn).Encode(host); err != nil {
		return 2
	}
	var r reply
	if err := json.NewDecoder(reader).Decode(&r); err != nil {
		return 2
	}
	for _, observation := range r.Denied {
		if err := json.NewEncoder(os.Stdout).Encode(observation); err != nil {
			return 2
		}
	}
	want := host
	switch input {
	case "canary", "filename", "neighbor", "alias":
		want = "denied"
	case "alternate", "alternate-large":
		want = "alternate-value"
	case "plain", "plain-large":
		if worker == "palette" {
			want = "color-value"
		}
	}
	if input == "alternate-large" || input == "plain-large" {
		want += ":" + host
	}
	if r.Value != want {
		return 10
	}
	return 0
}
