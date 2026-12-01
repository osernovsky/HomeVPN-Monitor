package monitorconfig

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// AcquireMaintenance prevents a watcher using the shared lease from running
// while cleanup removes observations. The DEV launcher for pre-lease builds
// also leaves a PID/start-time record, which must be checked before applying.
func AcquireMaintenance(dir string) (io.Closer, error) {
	lock, err := acquire(dir, "watch.lock")
	if err != nil {
		return nil, err
	}
	if err := checkLegacyWatcher(dir); err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

func checkLegacyWatcher(dir string) error {
	record, err := privateFile(filepath.Join(dir, "run", "watch.pid"), syscall.O_RDONLY)
	if errors.Is(err, ErrMissing) {
		return nil
	}
	if err != nil {
		return err
	}
	defer record.Close()
	const limit = 8 << 10
	data, err := io.ReadAll(io.LimitReader(record, limit+1))
	var identity struct {
		PID   int    `json:"pid"`
		Start uint64 `json:"start_ticks"`
	}
	if err != nil || len(data) > limit || json.Unmarshal(data, &identity) != nil || identity.PID <= 0 || identity.Start == 0 {
		return ErrIO
	}
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		return ErrIO
	}
	status, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(identity.PID), "stat"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	closeName := strings.LastIndexByte(string(status), ')')
	if err != nil || closeName < 0 {
		return ErrIO
	}
	fields := strings.Fields(string(status[closeName+1:]))
	if len(fields) < 20 {
		return ErrIO
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return ErrIO
	}
	if start == identity.Start && fields[0] != "Z" {
		return ErrBusy
	}
	return nil
}
