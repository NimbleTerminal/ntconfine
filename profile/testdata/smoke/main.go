// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

// Synthetic worker and trusted output oracle for the offline guest smoke test.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

func main() {
	if len(os.Args) != 3 {
		os.Exit(2)
	}
	conn := os.NewFile(3, "test-transport")
	defer conn.Close()
	role, action := os.Args[1], os.Args[2]
	if role == "worker" {
		// The fixture deliberately has a pre-readiness executable dependency.
		if err := syscall.Exec("/opt/fixture/child", []string{"child", "child", action}, []string{}); err != nil {
			os.Exit(4)
		}
	}
	if role == "child" {
		fmt.Fprintln(conn, "ready")
		path := "/opt/fixture/data/input"
		if action == "other" {
			path = "/opt/fixture/data/other"
		}
		if action == "deny" {
			path = "/opt/fixture/private/canary"
		}
		data, err := os.ReadFile(path)
		switch {
		case err == nil:
			fmt.Fprintln(conn, strings.TrimSpace(string(data)))
		case errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM):
			fmt.Fprintln(conn, "refused")
		default:
			fmt.Fprintln(conn, "unexpected")
		}
		return
	}
	if role != "oracle" {
		os.Exit(2)
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, 3, syscall.F_GETFL, 0)
	if errno != 0 || flags&syscall.O_NONBLOCK != 0 {
		os.Exit(3)
	}
	scan := bufio.NewScanner(conn)
	if !scan.Scan() {
		if scan.Err() == nil {
			os.Exit(11)
		}
		os.Exit(3)
	}
	if scan.Text() != "ready" || !scan.Scan() {
		os.Exit(3)
	}
	value := scan.Text()
	if action == "flaky" {
		name := "/tmp/ntconfine-profile-fixture-state"
		if _, e := os.Stat(name); e == nil {
			os.Remove(name)
			os.Exit(10)
		}
		if e := os.WriteFile(name, []byte("test"), 0600); e != nil {
			os.Exit(3)
		}
	}
	if action == "deny" {
		if value != "refused" {
			os.Exit(10)
		}
		fmt.Println(`{"operation":"read","path":"/opt/fixture/private/canary","errno":"EACCES"}`)
		return
	}
	if value != "fixture" {
		os.Exit(10)
	}
}
