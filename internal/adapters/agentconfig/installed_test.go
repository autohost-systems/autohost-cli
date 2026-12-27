// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package agentconfig

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckInstalled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := checkInstalled(path); err == nil {
		t.Fatal("expected an error when the config file does not exist")
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkInstalled(path); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
