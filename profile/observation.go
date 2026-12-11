// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package profile

import (
	"bufio"
	"bytes"
	"encoding/json"
	"nimbleterminal.dev/ntconfine/pkg/confine"
	"strings"
)

// Observation is optional diagnostic evidence from a case. Its origin and
// explanation have no bearing on approval or the output comparison.
type Observation struct {
	Operation string `json:"operation"`
	Path      string `json:"path"`
	Errno     string `json:"errno"`
}

func observations(stream string) []Observation {
	var found []Observation
	if len(stream) > 4096 {
		stream = stream[:4096]
	}
	scan := bufio.NewScanner(strings.NewReader(stream))
	for scan.Scan() && len(found) < 16 {
		var event Observation
		d := json.NewDecoder(bytes.NewReader(scan.Bytes()))
		d.DisallowUnknownFields()
		if err := d.Decode(&event); err != nil || !json.Valid(scan.Bytes()) {
			continue
		}
		if event.Errno != "EACCES" && event.Errno != "EPERM" {
			continue
		}
		event.Operation = confine.SanitizeTerminalText(event.Operation)
		event.Path = confine.SanitizeTerminalText(event.Path)
		if event.Operation != "" && event.Path != "" {
			found = append(found, event)
		}
	}
	return found
}
