package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/osernovsky/HomeVPN-Monitor/internal/privateinput"
	"github.com/osernovsky/HomeVPN-Monitor/internal/storage"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
)

const usage = "Usage: homevpn-import -url-file FILE\n" +
	"       homevpn-import -state-dir DIR [-subscription NAME] [-url-file FILE]\n" +
	"       homevpn-import -state-dir DIR -migrate\n\n" +
	"  -url-file      Private text file containing one HTTPS URL, or - for stdin.\n" +
	"  -state-dir     Private directory for the SQLite database. Reuses the saved URL if -url-file is omitted.\n" +
	"  -subscription  Subscription name within the database (default: default).\n" +
	"  -migrate       Upgrade an existing database without importing a subscription.\n"

type response struct {
	Status   string              `json:"status"`
	Category string              `json:"error_category,omitempty"`
	Report   subscription.Report `json:"report"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, subscription.NewImporter())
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
	err := flags.Parse(args)
	if err == flag.ErrHelp {
		fmt.Fprint(output, usage)
		return 0
	}
	if err != nil || flags.NArg() != 0 || (*stateDir == "" && (*path == "" || *name != "")) ||
		(*migrate && (*stateDir == "" || *path != "" || *name != "")) {
		return writeResponse(output, response{Status: "error", Category: "invalid_arguments"}, 2)
	}
	if *migrate {
		if err := storage.Migrate(ctx, *stateDir); err != nil {
			return writeResponse(output, response{Status: "error", Category: storage.ImportCategory(err)}, 1)
		}
		return writeResponse(output, response{Status: "ok"}, 0)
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
		if *name == "" {
			*name = "default"
		}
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
	return writeResponse(output, response{Status: "ok", Report: report}, 0)
}

func writeResponse(output io.Writer, result response, code int) int {
	if json.NewEncoder(output).Encode(result) != nil {
		return 1
	}
	return code
}
