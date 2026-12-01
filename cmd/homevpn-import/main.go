package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/osernovsky/HomeVPN-Monitor/internal/buildinfo"
	"github.com/osernovsky/HomeVPN-Monitor/internal/monitorconfig"
	"github.com/osernovsky/HomeVPN-Monitor/internal/privateinput"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
)

const usage = "Usage: homevpn-import -url-file FILE\n" +
	"       homevpn-import -state-dir DIR [-subscription NAME] [-url-file FILE]\n" +
	"       homevpn-import -state-dir DIR -migrate\n" +
	"       homevpn-import -state-dir DIR -cleanup-incompatible [-subscription NAME] [-apply]\n\n" +
	"  -url-file      Private text file containing one HTTPS URL, or - for stdin.\n" +
	"  -state-dir     Private directory for the SQLite database. Reuses the saved URL if -url-file is omitted.\n" +
	"  -subscription  Subscription name within the database (default: default).\n" +
	"  -migrate       Upgrade an existing database without importing a subscription.\n" +
	"  -xray PATH     Shared Xray path when there is no live watcher (also HOMEVPN_XRAY).\n" +
	"  -cleanup-incompatible  Inspect saved links without downloading the subscription.\n" +
	"  -apply         Apply cleanup with the watcher stopped. Without it, report the plan.\n"

type response struct {
	Status   string                 `json:"status"`
	Category string                 `json:"error_category,omitempty"`
	Report   subscription.Report    `json:"report"`
	Cleanup  *storage.CleanupReport `json:"cleanup,omitempty"`
}

func main() {
	if buildinfo.PrintVersion(os.Args[1:], os.Stdout) {
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, nil)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, input io.Reader, output io.Writer, importer *subscription.Importer) int {
	flags := flag.NewFlagSet("homevpn-import", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("url-file", "", "")
	stateDir := flags.String("state-dir", "", "")
	name := flags.String("subscription", "", "")
	migrate := flags.Bool("migrate", false, "")
	cleanup := flags.Bool("cleanup-incompatible", false, "")
	apply := flags.Bool("apply", false, "")
	xray := flags.String("xray", "", "")
	err := flags.Parse(args)
	if err == flag.ErrHelp {
		fmt.Fprint(output, usage)
		return 0
	}
	if err != nil || flags.NArg() != 0 || (*stateDir == "" && (*path == "" || *name != "")) ||
		(*migrate && (*stateDir == "" || *path != "" || *name != "" || *cleanup)) ||
		(*cleanup && (*stateDir == "" || *path != "")) || (*apply && !*cleanup) {
		return writeResponse(output, response{Status: "error", Category: "invalid_arguments"}, 2)
	}
	ctx, cancel := context.WithTimeout(ctx, subscription.RefreshTimeout)
	defer cancel()
	if *migrate {
		if err := storage.Migrate(ctx, *stateDir); err != nil {
			return writeResponse(output, response{Status: "error", Category: storage.ImportCategory(err)}, 1)
		}
		return writeResponse(output, response{Status: "ok"}, 0)
	}
	if importer == nil {
		importer = subscription.NewImporter().WithCompatibility(monitorconfig.XrayResolver(*stateDir, *xray))
	}
	if *name == "" {
		*name = "default"
	}
	if *cleanup {
		return cleanupStored(ctx, output, *stateDir, *name, importer, *apply)
	}

	var source string
	if *path == "-" {
		source, err = privateinput.Read(input)
	} else if *path != "" {
		source, err = privateinput.ReadFile(*path)
	}
	if err != nil {
		return writeResponse(output, response{Status: "error", Category: "invalid_input"}, 2)
	}

	var report subscription.Report
	if *stateDir == "" {
		var result subscription.Result
		result, err = importer.Refresh(ctx, source, subscription.Snapshot{})
		report = result.Report
	} else {
		store, openErr := storage.Open(ctx, *stateDir)
		if openErr != nil {
			return writeResponse(output, response{Status: "error", Category: storage.ImportCategory(openErr)}, 1)
		}
		defer store.Close()
		report, err = store.RefreshSubscription(ctx, *name, source, importer)
	}
	if err != nil {
		return writeResponse(output, response{Status: "error", Category: storage.ImportCategory(err), Report: report}, 1)
	}
	status := "ok"
	if *stateDir == "" {
		status = "preview"
	}
	return writeResponse(output, response{Status: status, Report: report}, 0)
}

func cleanupStored(ctx context.Context, output io.Writer, dir, name string, checker *subscription.Importer, apply bool) int {
	if apply {
		lease, err := monitorconfig.AcquireMaintenance(dir)
		if err != nil {
			category := "maintenance_unavailable"
			if errors.Is(err, monitorconfig.ErrBusy) {
				category = "watcher_already_running"
			}
			return writeResponse(output, response{Status: "error", Category: category}, 1)
		}
		defer lease.Close()
	}
	store, err := storage.OpenExisting(ctx, dir)
	if err != nil {
		return writeResponse(output, response{Status: "error", Category: storage.ImportCategory(err)}, 1)
	}
	defer store.Close()
	result, err := store.CleanupIncompatible(ctx, name, checker, apply)
	if err != nil {
		return writeResponse(output, response{Status: "error", Category: storage.ImportCategory(err)}, 1)
	}
	status := "preview"
	if apply {
		status = "ok"
	}
	return writeResponse(output, response{Status: status, Cleanup: &result}, 0)
}

func writeResponse(output io.Writer, result response, code int) int {
	if json.NewEncoder(output).Encode(result) != nil {
		return 1
	}
	return code
}
