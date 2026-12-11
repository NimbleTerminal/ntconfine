// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// archiveFiles returns the files the release archive is given beside the
// binary, as .goreleaser.yaml lists them under archives.
func archiveFiles(t *testing.T) []string {
	t.Helper()
	config, err := os.ReadFile(".goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, archives, found := strings.Cut(string(config), "\narchives:\n")
	if !found {
		t.Fatal("no archives section in .goreleaser.yaml")
	}
	// The section ends at the next line that is not indented.
	if end := regexp.MustCompile(`(?m)^\S`).FindStringIndex(archives); end != nil {
		archives = archives[:end[0]]
	}
	var files []string
	for _, m := range regexp.MustCompile(`(?m)^\s+- (?:src: )?([A-Za-z0-9_./-]+)\s*$`).FindAllStringSubmatch(archives, -1) {
		files = append(files, m[1])
	}
	if len(files) == 0 {
		t.Fatal("no files found under archives in .goreleaser.yaml")
	}
	return files
}

// Someone who downloads a release has the archive and nothing else. The
// documents in it must not send them to a file that is not there: the
// security document and the changelog that the others link to, and whatever
// they are told to install from packaging/. The Linux archive once told
// Ubuntu users to install an AppArmor profile it did not hold.
func TestReleaseArchiveHoldsWhatItsDocumentsSendTheReaderTo(t *testing.T) {
	if _, err := os.Stat("pkg/confine"); errors.Is(err, os.ErrNotExist) {
		t.Skip("runs in a repository checkout holding all workspace modules")
	}
	files := archiveFiles(t)
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("the archive lists %s: %v", f, err)
		}
	}
	for _, doc := range []string{"SECURITY.md", "CHANGELOG.md", "PROFILING.md", "profile/README.md"} {
		if !slices.Contains(files, doc) {
			t.Errorf("the archive does not hold %s, which its other documents link to", doc)
		}
	}
	packaged := regexp.MustCompile(`packaging/[A-Za-z0-9_./-]+`)
	for _, doc := range files {
		if !strings.HasSuffix(doc, ".md") {
			continue
		}
		text, err := os.ReadFile(doc)
		if err != nil {
			continue // reported above
		}
		for _, name := range packaged.FindAllString(string(text), -1) {
			name = strings.TrimRight(name, "./")
			if info, err := os.Stat(name); err != nil || info.IsDir() {
				continue // a directory, or not a file of this repository
			}
			if !slices.Contains(files, name) {
				t.Errorf("%s names %s, which the archive does not hold", doc, name)
			}
		}
	}
}
