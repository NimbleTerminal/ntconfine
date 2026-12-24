// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package profile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"nimbleterminal.dev/ntconfine/pkg/confine"
)

type Grant struct {
	ID         string          `json:"id"`
	Field      string          `json:"field"`
	Value      json.RawMessage `json:"value"`
	Why        string          `json:"why"`
	NeededBy   []string        `json:"needed_by"`
	Exposes    string          `json:"exposes"`
	ProposedBy string          `json:"proposed_by"`
}
type Refusal struct {
	Want string `json:"want"`
	Why  string `json:"why"`
}

var errDuplicateRenderedGrant = errors.New("duplicate rendered grant")

type Profile struct {
	Version   int       `json:"version"`
	Worker    string    `json:"worker"`
	Platform  string    `json:"platform"`
	Purpose   string    `json:"purpose"`
	Vars      []string  `json:"vars"`
	Grants    []Grant   `json:"grants"`
	Refused   []Refusal `json:"refused"`
	Forbidden []string  `json:"forbidden"`
}

// Decode reads one bounded JSON document, rejecting unknown fields and trailing data.
func Decode(r io.Reader, out any) error {
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if len(data) > limit {
		return errors.New("document exceeds 1 MiB")
	}
	keys := json.NewDecoder(bytes.NewReader(data))
	keys.UseNumber()
	if err := uniqueKeys(keys, 0); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err = d.Decode(out); err != nil {
		return err
	}
	if err = d.Decode(new(any)); err != io.EOF {
		return errors.New("expected a single JSON document")
	}
	return nil
}

// encoding/json matches struct fields without case sensitivity and otherwise
// lets later keys overwrite earlier ones. Refuse ambiguous review documents.
func uniqueKeys(d *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("document nesting exceeds 64")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		if depth == 0 {
			return errors.New("expected JSON object")
		}
		return nil
	}
	if depth == 0 && delim != '{' {
		return errors.New("expected JSON object")
	}
	seen := map[string]bool{}
	for d.More() {
		if delim == '{' {
			key, err := d.Token()
			if err != nil {
				return err
			}
			s, ok := key.(string)
			if !ok {
				return errors.New("invalid key")
			}
			for i := 0; i < len(s); i++ {
				if s[i] < 0x20 || s[i] > 0x7e {
					return fmt.Errorf("non-ASCII or control character in JSON key %q", s)
				}
			}
			s = strings.ToLower(s)
			if seen[s] {
				return fmt.Errorf("duplicate JSON key %q", s)
			}
			seen[s] = true
		}
		if err := uniqueKeys(d, depth+1); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}

var variable = regexp.MustCompile(`\$\{([A-Z][A-Z0-9_]*)\}`)
var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,95}$`)
var fields = []string{"ReadPaths", "WritePaths", "ExecPaths", "ProxySocket", "AllowUnsandboxed", "GPU", "Camera", "Speaker", "AllowSignals", "AllowMetadata", "AllowTruncate", "MaxProcesses", "MaxOpenFiles", "MaxAddressSpace"}

type Environment struct {
	Worker         string            `json:"worker"`
	Stage          string            `json:"stage"`
	Vars           map[string]string `json:"vars"`
	ProxyEndpoint  string            `json:"proxy_endpoint,omitempty"`
	ForbiddenPaths []string          `json:"forbidden_paths"`
}

func expand(s string, vars map[string]string, declared []string) (string, error) {
	missing := false
	expanded := variable.ReplaceAllStringFunc(s, func(v string) string {
		k := v[2 : len(v)-1]
		value := vars[k]
		if !slices.Contains(declared, k) || value == "" {
			missing = true
		}
		return value
	})
	if missing || strings.Contains(expanded, "$") {
		return "", errors.New("unset or invalid variable")
	}
	p, err := canonical(expanded)
	if err != nil {
		return "", err
	}
	if p != expanded {
		return "", errors.New("symlink in grant: use canonical path")
	}
	return p, nil
}

func applyGrant(p *confine.Policy, g Grant, e Environment, vars []string) error {
	if len(g.Value) == 0 || string(g.Value) == "null" {
		return errors.New("grant requires a value")
	}
	switch g.Field {
	case "ReadPaths", "WritePaths", "ExecPaths", "ProxySocket":
		var s string
		if err := json.Unmarshal(g.Value, &s); err != nil {
			return err
		}
		name, err := expand(s, e.Vars, vars)
		if err != nil {
			return err
		}
		switch g.Field {
		case "ReadPaths":
			p.ReadPaths = append(p.ReadPaths, name)
		case "WritePaths":
			p.WritePaths = append(p.WritePaths, name)
		case "ExecPaths":
			p.ExecPaths = append(p.ExecPaths, name)
		default:
			p.ProxySocket = name
		}
	case "MaxAddressSpace", "MaxOpenFiles", "MaxProcesses":
		var n uint64
		if err := json.Unmarshal(g.Value, &n); err != nil {
			return err
		}
		if n == 0 {
			return errors.New("omit zero limit")
		}
		switch g.Field {
		case "MaxAddressSpace":
			p.MaxAddressSpace = n
		case "MaxOpenFiles":
			p.MaxOpenFiles = n
		default:
			p.MaxProcesses = n
		}
	case "AllowUnsandboxed":
		return errors.New("AllowUnsandboxed is forbidden")
	default:
		if string(g.Value) != "true" {
			return errors.New("capability grant requires true")
		}
		switch g.Field {
		case "GPU":
			p.GPU = true
		case "Camera":
			p.Camera = true
		case "Speaker":
			p.Speaker = true
		case "AllowMetadata":
			p.AllowMetadata = true
		case "AllowSignals":
			p.AllowSignals = true
		case "AllowTruncate":
			p.AllowTruncate = true
		default:
			return fmt.Errorf("unknown field %q", g.Field)
		}
	}
	return nil
}

func (f Profile) Render(e Environment) (confine.Policy, error) {
	var p confine.Policy
	if f.Version != 1 || f.Platform != runtime.GOOS || (f.Platform != "linux" && f.Platform != "darwin") || !identifier.MatchString(f.Worker) || strings.TrimSpace(f.Purpose) == "" {
		return p, errors.New("invalid profile version, platform, worker or purpose")
	}
	for _, v := range f.Vars {
		if e.Vars[v] == "" {
			return p, fmt.Errorf("unset variable %q", v)
		}
	}
	for _, v := range f.Forbidden {
		if !slices.Contains(fields, v) {
			return p, fmt.Errorf("unknown forbidden field %q", v)
		}
	}
	for _, v := range f.Refused {
		if v.Want == "" || v.Why == "" {
			return p, errors.New("incomplete refusal")
		}
	}
	ids := map[string]bool{}
	scalar := map[string]bool{}
	for _, g := range f.Grants {
		if !identifier.MatchString(g.ID) || ids[g.ID] || strings.TrimSpace(g.Why) == "" || strings.TrimSpace(g.Exposes) == "" || len(g.NeededBy) == 0 || strings.TrimSpace(g.ProposedBy) == "" {
			return p, fmt.Errorf("incomplete or duplicate grant %q", g.ID)
		}
		ids[g.ID] = true
		if slices.Contains(f.Forbidden, g.Field) {
			return p, fmt.Errorf("forbidden field %q", g.Field)
		}
		if !slices.Contains([]string{"ReadPaths", "WritePaths", "ExecPaths"}, g.Field) {
			if scalar[g.Field] {
				return p, fmt.Errorf("duplicate field %q", g.Field)
			}
			scalar[g.Field] = true
		}
		if err := applyGrant(&p, g, e, f.Vars); err != nil {
			return p, fmt.Errorf("grant %q: %w", g.ID, err)
		}
	}
	if slices.Contains(f.Forbidden, "AllowTruncate") && runtime.GOOS == "linux" && p.GPU {
		return p, errors.New("GPU implies forbidden AllowTruncate")
	}
	for _, paths := range [][]string{p.ReadPaths, p.WritePaths, p.ExecPaths} {
		slices.Sort(paths)
		if len(slices.Compact(slices.Clone(paths))) != len(paths) {
			return p, errDuplicateRenderedGrant
		}
	}
	if !slices.Contains(p.ExecPaths, e.Worker) {
		return p, errors.New("worker needs an explicit executable grant")
	}
	return p, Check(p, e)
}
