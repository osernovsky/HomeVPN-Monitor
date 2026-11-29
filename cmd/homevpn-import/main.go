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

	"github.com/osernovsky/HomeVPN-Monitor/internal/privateinput"
	"github.com/osernovsky/HomeVPN-Monitor/internal/subscription"
)

const usage = "Usage: homevpn-import -url-file FILE\n\n" +
	"  -url-file  Private text file containing one HTTPS URL, or - for stdin.\n"

type response struct {
	Status   string              `json:"status"`
	Category string              `json:"error_category,omitempty"`
	Report   subscription.Report `json:"report"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, input io.Reader, output io.Writer) int {
	flags := flag.NewFlagSet("homevpn-import", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("url-file", "", "")
	err := flags.Parse(args)
	if err == flag.ErrHelp {
		fmt.Fprint(output, usage)
		return 0
	}
	if err != nil || *path == "" || flags.NArg() != 0 {
		return writeResponse(output, response{Status: "error", Category: "invalid_arguments"}, 2)
	}

	var source string
	if *path == "-" {
		source, err = privateinput.Read(input)
	} else {
		source, err = privateinput.ReadFile(*path)
	}
	if err != nil {
		return writeResponse(output, response{Status: "error", Category: "invalid_input"}, 2)
	}

	result, err := subscription.NewImporter().Refresh(ctx, source, subscription.Snapshot{})
	if err != nil {
		category := subscription.Error("import")
		errors.As(err, &category)
		return writeResponse(output, response{Status: "error", Category: string(category), Report: result.Report}, 1)
	}
	return writeResponse(output, response{Status: "ok", Report: result.Report}, 0)
}

func writeResponse(output io.Writer, result response, code int) int {
	if json.NewEncoder(output).Encode(result) != nil {
		return 1
	}
	return code
}
