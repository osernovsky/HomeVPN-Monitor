package monitorconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
)

func TestXraySelectionUsesWatcherAndDetectsReplacement(t *testing.T) {
	t.Setenv("HOMEVPN_XRAY", "")
	dir, err := os.MkdirTemp("", "hvm-xray-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	a, b, alias := filepath.Join(dir, "xray-a"), filepath.Join(dir, "xray-b"), filepath.Join(dir, "current")
	for _, path := range []string{a, b} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(a, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := XrayResolver(dir, "")(t.Context()); err != subscription.ErrXrayRequired {
		t.Fatal("offline resolver selected a nonconfigured executable")
	}
	t.Setenv("HOMEVPN_XRAY", alias)
	if _, err := XrayResolver(dir, "")(t.Context()); err != nil {
		t.Fatalf("shared environment setting failed: %v", err)
	}
	t.Setenv("HOMEVPN_XRAY", "")
	watcher, err := StartWatcher(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer watcher.Close()
	if _, err := XrayResolver(dir, a)(t.Context()); err != subscription.ErrXrayChanged {
		t.Fatal("a watcher without a confirmed core path allowed fallback")
	}
	watcher.SetXrayPath(alias)
	if _, err := XrayResolver(dir, b)(t.Context()); err != subscription.ErrXrayChanged {
		t.Fatal("a different executable bypassed the watcher selection")
	}
	if _, err := XrayResolver(dir, a)(t.Context()); err != nil {
		t.Fatalf("an alias of the watcher's executable was rejected: %v", err)
	}
	session, err := XrayResolver(dir, "")(t.Context())
	if err != nil || session.Verify(t.Context()) != nil {
		t.Fatal("the live watcher did not provide the executable")
	}
	if err := os.WriteFile(a, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if session.Verify(t.Context()) != subscription.ErrXrayChanged {
		t.Fatal("a replacement at the same path was not detected")
	}
	session, err = XrayResolver(dir, "")(t.Context())
	if err != nil || session.Verify(t.Context()) != nil {
		t.Fatal("another manual import did not accept the new executable for testing")
	}
	if err := os.Symlink(b, alias+".next"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(alias+".next", alias); err != nil {
		t.Fatal(err)
	}
	if session.Verify(t.Context()) != subscription.ErrXrayChanged {
		t.Fatal("a change to the selected symlink was not detected")
	}
}

func TestMaintenanceLeaseExcludesWatchers(t *testing.T) {
	dir, err := os.MkdirTemp("", "hvm-maint-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	watcher, err := StartWatcher(dir)
	if err != nil {
		t.Fatal(err)
	}
	if lock, err := AcquireMaintenance(dir); err != ErrBusy {
		if lock != nil {
			lock.Close()
		}
		watcher.Close()
		t.Fatal("maintenance can overlap a live watcher")
	}
	watcher.Close()
	lease, err := AcquireMaintenance(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if another, err := StartWatcher(dir); err != ErrBusy {
		if another != nil {
			another.Close()
		}
		t.Fatal("a watcher can start during maintenance")
	}
}

func TestLegacyWatcherBlocksCleanupAndUnconfirmedXray(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the DEV launcher records Linux /proc start ticks")
	}
	dir, err := os.MkdirTemp("", "hvm-legacy-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "run")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	status, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(status[strings.LastIndexByte(string(status), ')')+1:]))
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	writeRecord := func(ticks uint64) {
		data, err := json.Marshal(map[string]any{"pid": os.Getpid(), "start_ticks": ticks})
		if err != nil || os.WriteFile(filepath.Join(path, "watch.pid"), data, 0o600) != nil {
			t.Fatal("could not write the synthetic launcher record")
		}
	}
	writeRecord(start)
	if lock, err := AcquireMaintenance(dir); err != ErrBusy {
		if lock != nil {
			lock.Close()
		}
		t.Fatal("a pre-lease watcher did not block maintenance")
	}
	if _, err := XrayResolver(dir, "xray")(t.Context()); err != subscription.ErrXrayChanged {
		t.Fatal("an unconfirmed pre-lease watcher allowed arbitrary Xray selection")
	}
	writeRecord(start + 1)
	lease, err := AcquireMaintenance(dir)
	if err != nil {
		t.Fatal("a recycled PID prevented maintenance")
	}
	lease.Close()
}
