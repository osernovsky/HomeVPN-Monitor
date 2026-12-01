package subscription

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/probe"
	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

func TestCompatibilityErrorsNeverReconcileAResponse(t *testing.T) {
	const rejected = "rejected.example.invalid"
	body := link(rejected, "security=none&type=ws", "Old") + "\n" + link("new.example.invalid", "security=tls", "New")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, body)
	}))
	t.Cleanup(server.Close)
	previous := Snapshot{Nodes: []Node{{ID: "previous", Active: true}}}
	for _, spec := range []struct {
		want    Error
		health  probe.Code
		check   probe.Code
		verify  error
		missing bool
	}{
		{want: ErrXrayRequired, missing: true},
		{want: ErrXrayMissing, health: probe.XrayMissing},
		{want: ErrXrayHealth, health: probe.XrayConfig},
		{want: ErrXrayStart, check: probe.XrayStart},
		{want: ErrXrayTemporary, check: probe.Setup},
		{want: ErrXrayTemporary, check: probe.Cleanup},
		{want: ErrXrayAmbiguous, check: probe.XrayValidation},
		{want: ErrXrayTimeout, check: probe.Timeout},
		{want: ErrCancelled, check: probe.Cancelled},
		{want: ErrXrayChanged, verify: ErrXrayChanged},
	} {
		t.Run(string(spec.want)+"/"+string(spec.check), func(t *testing.T) {
			fixture := compatibilityFixture{health: spec.health,
				check: func(_ context.Context, out vless.Outbound) probe.Code {
					if out.Settings.Address == rejected {
						return probe.XrayConfig
					}
					return spec.check
				}, verify: func(context.Context) error { return spec.verify }}
			resolve := fixture.resolve
			if spec.missing {
				resolve = nil
			}
			importer := trustedImporter(server, time.Second, maxBodyBytes).WithCompatibility(resolve)
			got, err := importer.Refresh(t.Context(), server.URL, previous)
			if err != spec.want || !reflect.DeepEqual(got.Snapshot, previous) || !reflect.DeepEqual(got.Plan, Plan{}) ||
				got.Report.Committed || got.Report.XrayRejected != 0 || got.Report.Accepted != 0 || got.Report.Uncommitted != 2 {
				t.Fatalf("uncertain validation lost previous membership or reported acceptance: %v, %v", err, got)
			}
		})
	}
	allRejected := compatibilityFixture{check: func(context.Context, vless.Outbound) probe.Code { return probe.XrayConfig }}
	got, err := trustedImporter(server, time.Second, maxBodyBytes).WithCompatibility(allRejected.resolve).Refresh(t.Context(), server.URL, previous)
	if err != ErrNoUsable || got.Report.XrayRejected != 2 || got.Report.Uncommitted != 0 || !reflect.DeepEqual(got.Snapshot, previous) {
		t.Fatalf("an all-rejected update emptied the previous snapshot: %v, %v", err, got)
	}
}

func TestCompatibilityWorkersBoundedAndJoinedOnInterruption(t *testing.T) {
	var rows []string
	for i := 0; i < concurrentConfigTests+5; i++ {
		rows = append(rows, link(fmt.Sprintf("node%d.example.invalid", i), "security=tls", "Test"))
	}
	nodes, _, err := parse([]byte(strings.Join(rows, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []struct {
		name  string
		limit time.Duration
		want  Error
	}{
		{"cancel", 5 * time.Second, ErrCancelled},
		{"deadline", 300 * time.Millisecond, ErrXrayTimeout},
	} {
		t.Run(spec.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), spec.limit)
			defer cancel()
			started := make(chan struct{}, len(nodes))
			var live atomic.Int32
			engine := compatibilityFixture{check: func(ctx context.Context, _ vless.Outbound) probe.Code {
				live.Add(1)
				defer live.Add(-1)
				started <- struct{}{}
				<-ctx.Done()
				return probe.Cancelled
			}}
			done := make(chan error, 1)
			go func() {
				_, err := NewImporter().WithCompatibility(engine.resolve).Qualify(ctx, nodes)
				done <- err
			}()
			for range concurrentConfigTests {
				select {
				case <-started:
				case <-time.After(5 * time.Second):
					t.Fatal("the validation pool did not start")
				}
			}
			if spec.want == ErrCancelled {
				cancel()
			}
			select {
			case result := <-done:
				if result != spec.want || len(started) != 0 || live.Load() != 0 {
					t.Fatal("validation did not honor its worker bound or wait for the tests to exit")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("validation did not return after cancellation")
			}
		})
	}
}

func TestXraySubscriptionCompatibility(t *testing.T) {
	binary := os.Getenv("HOMEVPN_TEST_XRAY")
	if binary == "" {
		t.Skip("set HOMEVPN_TEST_XRAY to run local Xray validation")
	}
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	password := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	rows := []string{
		link("192.0.2.10", "security=reality&type=tcp&flow=xtls-rprx-vision&sni=demo.example.invalid&fp=firefox&pbk="+password+"&sid=0123abcd", "Reality"),
		link("192.0.2.11", "security=tls&type=xhttp&path=%2Fstream", "TLS"),
		link("192.0.2.12", "security=tls&type=ws&path=%2Fsocket", "Compatible%20WS"),
		link("203.0.113.19", "security=none&type=ws", "Rejected%20WS"),
		link("127.0.0.1", "security=none&type=ws", "Local%20WS"),
		link("192.0.2.13", "security=tls&type=kcp", "Parser%20reject"),
		"ss://synthetic@192.0.2.22:443",
		link("192.0.2.12", "path=%2Fsocket&type=ws&security=tls", "Duplicate"),
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, strings.Join(rows, "\n"))
	}))
	t.Cleanup(server.Close)
	importer := trustedImporter(server, 5*time.Second, maxBodyBytes).WithCompatibility(func(context.Context) (Compatibility, error) {
		return Compatibility{Engine: probe.Engine{Binary: binary}}, nil
	})
	got, err := importer.Refresh(t.Context(), server.URL, Snapshot{})
	r := got.Report
	if err != nil || len(got.Snapshot.Nodes) != 4 || r.Rows != 8 || r.Compatible != 4 || r.ParserRejected != 1 || r.XrayRejected != 1 ||
		r.Foreign != 1 || r.Duplicates != 1 || r.Invalid != 0 || r.Accepted != 0 || r.Committed || r.Uncommitted != 4 ||
		r.Rows != r.Accepted+r.ParserRejected+r.XrayRejected+r.Foreign+r.Duplicates+r.Invalid+r.Uncommitted {
		t.Fatalf("local Xray did not produce the expected disjoint categories: %v, %v", err, got)
	}
}
