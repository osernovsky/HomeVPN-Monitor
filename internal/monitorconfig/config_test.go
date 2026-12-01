package monitorconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func shortState(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hvm-cfg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func demoSettings() Settings {
	return Settings{
		Interval: 5 * time.Minute, Parallelism: 3, Timeout: 10 * time.Second,
		ControlURL: "https://control.example.invalid/internal?secret=synthetic",
		VPNURL:     "https://vpn.example.invalid/hidden?token=synthetic",
	}
}

func TestAtomicConfigSaveAndCompetingWriters(t *testing.T) {
	dir := shortState(t)
	if _, err := Load(dir); err != ErrMissing {
		t.Fatal("a new state directory already has saved settings")
	}
	first, err := Save(dir, "", demoSettings())
	if err != nil || !ValidRevision(first.Revision) {
		t.Fatalf("first save: %v", err)
	}
	if got, err := Save(dir, first.Revision, demoSettings()); got != first || err != nil {
		t.Fatal("an identical save advanced the revision")
	}
	for _, invalid := range []Settings{
		{Interval: time.Hour + time.Second}, {Timeout: time.Nanosecond}, {Parallelism: 17},
		{Interval: first.Settings.Interval, Timeout: first.Settings.Timeout, Parallelism: 3,
			ControlURL: first.Settings.ControlURL, VPNURL: "https://user:pass@fixture.invalid/#frag"},
	} {
		if _, err := Save(dir, first.Revision, invalid); err != ErrInvalid {
			t.Fatal("invalid values reached the writer")
		}
	}
	if got, err := Load(dir); got != first || err != nil {
		t.Fatal("a failed save replaced the last working settings")
	}
	type result struct {
		doc Document
		err error
	}
	results := make(chan result, 2)
	for _, parallel := range []int{4, 5} {
		go func() {
			next := demoSettings()
			next.Parallelism = parallel
			doc, err := Save(dir, first.Revision, next)
			results <- result{doc, err}
		}()
	}
	var winner Document
	var conflicts int
	for range 2 {
		outcome := <-results
		switch outcome.err {
		case nil:
			winner = outcome.doc
		case ErrConflict, ErrBusy:
			conflicts++
		default:
			t.Fatal(outcome.err)
		}
	}
	if conflicts != 1 || winner.Revision == first.Revision || winner.Revision == "" {
		t.Fatal("two writers used the same revision")
	}
	if opened, err := Load(dir); err != nil || opened != winner {
		t.Fatal("the committed configuration could not be reopened")
	}
	path := filepath.Join(dir, fileName)
	info, err := os.Stat(path)
	if err != nil || info.Mode() != 0o600 {
		t.Fatal("configuration is not a private regular file")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err != ErrPermissions {
		t.Fatal("insecure configuration permissions were accepted")
	}
}

func TestCorruptVersionsAndSymlinksAreRejected(t *testing.T) {
	dir := shortState(t)
	path := filepath.Join(dir, fileName)
	for _, raw := range []string{"{", `{"version":99}`, `{"version":1,"private_extra":true}`, `{} {}`} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Save(dir, "", demoSettings()); err != ErrInvalid {
			t.Fatal("saving overwrote an unreadable configuration")
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != raw {
			t.Fatal("the original configuration disappeared")
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err != ErrPermissions {
		t.Fatal("the reader followed a symbolic link")
	}
}

func TestLongBootstrapTargetsCanBeConfirmedAndSaved(t *testing.T) {
	dir := shortState(t)
	w, err := StartWatcher(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	s := demoSettings()
	s.ControlURL = "https://control.example.invalid/?initial=1" + strings.Repeat("&x=1", 15000)
	s.VPNURL = "https://vpn.example.invalid/?initial=1" + strings.Repeat("&y=2", 15000)
	w.Confirm(Confirmation{Subscription: "demo", Settings: s})
	if got, err := Live(t.Context(), dir, "demo"); err != nil || got.Settings != s {
		t.Fatal("a target accepted at startup did not fit in the local acknowledgement")
	}
	s.Parallelism++
	doc, err := Save(dir, "", s)
	if err != nil {
		t.Fatal(err)
	}
	if loaded, err := Load(dir); err != nil || loaded != doc || loaded.Settings != s {
		t.Fatal("editing parallelism changed or lost an existing full target")
	}
}

func TestLiveConfirmationRequiresLeaseAndMatchingSubscription(t *testing.T) {
	dir := shortState(t)
	w, err := StartWatcher(dir)
	if err != nil {
		t.Fatal(err)
	}
	if duplicate, err := StartWatcher(dir); duplicate != nil || err != ErrBusy {
		t.Fatal("the same state directory admitted a second watcher")
	}
	if _, err := Live(t.Context(), dir, "demo"); err != ErrWatcher {
		t.Fatal("a pending watcher confirmed startup before applying parameters")
	}
	doc, err := Save(dir, "", demoSettings())
	if err != nil {
		t.Fatal(err)
	}
	want := Confirmation{Subscription: "demo", Revision: doc.Revision, Settings: doc.Settings}
	w.Confirm(want)
	if got, err := Live(t.Context(), dir, "demo"); err != nil || got != want {
		t.Fatal("the live watcher did not publish its effective revision")
	}
	if _, err := Live(t.Context(), dir, "other"); err != ErrWatcher {
		t.Fatal("a different subscription was allowed to reuse the confirmation")
	}
	w.Close()
	if _, err := Live(t.Context(), dir, "demo"); err != ErrWatcher {
		t.Fatal("a stopped watcher still confirmed application")
	}
	replacement, err := StartWatcher(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	if doc, err := replacement.Load(); err != nil || doc.Revision != want.Revision {
		t.Fatal("a restarted instance couldn't recover the saved revision")
	}
	if _, err := Live(t.Context(), dir, "demo"); err != ErrWatcher {
		t.Fatal("a restarted watcher inherited a stale acknowledgement")
	}
}
