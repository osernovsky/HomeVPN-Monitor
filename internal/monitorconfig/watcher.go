package monitorconfig

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const (
	socketName  = "watch.sock"
	socketLimit = 300 * time.Millisecond
)

// Confirmation travels only over the private local socket. Full target URLs
// are needed to select the correct series and must not be sent to a browser.
type Confirmation struct {
	Subscription string   `json:"subscription"`
	Revision     string   `json:"revision"`
	Settings     Settings `json:"settings"`
	ReloadError  Error    `json:"reload_error,omitempty"`
	XrayPath     string   `json:"xray_path,omitempty"`
}

type Watcher struct {
	dir      string
	lock     *os.File
	listener *net.UnixListener
	done     chan struct{}
	mu       sync.RWMutex
	current  Confirmation
	xrayPath string
}

// StartWatcher takes an exclusive lease before removing a stale socket.
// The lease covers all subscription names in this state directory.
func StartWatcher(dir string) (*Watcher, error) {
	lock, err := acquire(dir, "watch.lock")
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, socketName)
	listener, err := listen(path)
	if err != nil {
		lock.Close()
		return nil, err
	}
	w := &Watcher{dir: dir, lock: lock, listener: listener, done: make(chan struct{})}
	go w.serve()
	return w, nil
}

func listen(path string) (*net.UnixListener, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeType != os.ModeSocket || !owned(info) {
			return nil, ErrPermissions
		}
		if os.Remove(path) != nil {
			return nil, ErrIO
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, ErrIO
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, ErrIO
	}
	if os.Chmod(path, 0o600) != nil {
		listener.Close()
		return nil, ErrPermissions
	}
	return listener, nil
}

func (w *Watcher) Close() {
	w.listener.Close()
	<-w.done
	w.lock.Close()
}

func (w *Watcher) Load() (Document, error) { return Load(w.dir) }

func (w *Watcher) SetXrayPath(path string) {
	w.mu.Lock()
	w.xrayPath = path
	w.mu.Unlock()
}

func (w *Watcher) Confirm(current Confirmation) {
	w.mu.Lock()
	w.current = current
	w.mu.Unlock()
}

func (w *Watcher) serve() {
	defer close(w.done)
	for {
		conn, err := w.listener.AcceptUnix()
		if err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(socketLimit))
		w.mu.RLock()
		current := w.current
		current.XrayPath = w.xrayPath
		w.mu.RUnlock()
		_ = encode(conn, current)
		conn.Close()
	}
}

// Live requires a reply from a listening process for this subscription. A
// leftover socket or a saved configuration alone cannot confirm application.
func Live(ctx context.Context, dir, subscription string) (Confirmation, error) {
	reply, err := readConfirmation(ctx, dir)
	if err != nil || reply.Subscription != subscription ||
		(reply.Revision != "" && !ValidRevision(reply.Revision)) || reply.Settings.Interval <= 0 ||
		reply.Settings.Parallelism <= 0 || reply.Settings.Timeout <= 0 ||
		Origin(reply.Settings.ControlURL) == "" || Origin(reply.Settings.VPNURL) == "" {
		return Confirmation{}, ErrWatcher
	}
	return reply, nil
}

func readConfirmation(ctx context.Context, dir string) (Confirmation, error) {
	if err := privateDirectory(dir); err != nil {
		return Confirmation{}, err
	}
	path := filepath.Join(dir, socketName)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return Confirmation{}, ErrMissing
	}
	if err != nil || info.Mode() != os.ModeSocket|0o600 || !owned(info) {
		return Confirmation{}, ErrWatcher
	}
	ctx, cancel := context.WithTimeout(ctx, socketLimit)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrNotExist) {
		return Confirmation{}, ErrMissing
	}
	if err != nil {
		return Confirmation{}, ErrWatcher
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	var reply Confirmation
	if !decode(conn, &reply) {
		return Confirmation{}, ErrWatcher
	}
	return reply, nil
}
