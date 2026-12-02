package probe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/osernovsky/HomeVPN-Monitor/internal/vless"
)

const (
	loopback  = "127.0.0.1"
	socksUser = "homevpn"
)

func writeClientConfig(dir string, outbound vless.Outbound, proxy socksProxy) (string, error) {
	// The URI supplies only one VLESS outbound. The listener is generated here.
	config := map[string]any{
		"log": map[string]string{"access": "none", "error": "none", "loglevel": "none"},
		"inbounds": []any{map[string]any{
			"listen":   loopback,
			"port":     proxy.port,
			"protocol": "socks",
			"settings": map[string]any{
				"auth":  "password",
				"users": []any{map[string]string{"user": socksUser, "pass": proxy.password}},
				"udp":   false,
			},
		}},
		"outbounds": []vless.Outbound{outbound},
	}
	data, err := json.Marshal(config)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "client.json")
	return path, os.WriteFile(path, data, 0o600)
}

type xrayProcess struct {
	command *exec.Cmd
	done    chan struct{}
}

func xrayCommand(ctx context.Context, binary, config string, validate bool) (*exec.Cmd, Code) {
	path, code := Executable(binary)
	if code != OK {
		return nil, code
	}
	args := []string{"run", "-config", config}
	if validate {
		args = append(args, "-test")
	}
	command := exec.CommandContext(ctx, path, args...)
	command.Dir = filepath.Dir(config)
	// An inherited confdir would be merged even with -config. Disable it and
	// the optional browser dialer so this process uses only our configuration.
	command.Env = slices.DeleteFunc(command.Environ(), func(pair string) bool {
		name, _, _ := strings.Cut(pair, "=")
		switch strings.ReplaceAll(strings.ToUpper(name), ".", "_") {
		case "XRAY_LOCATION_CONFDIR", "XRAY_BROWSER_DIALER", "HOMEVPN_CONTROL_URL", "HOMEVPN_VPN_URL":
			return true
		}
		return false
	})
	// Leave stdout and stderr disconnected. Xray can emit private settings.
	return command, OK
}

// Executable resolves a configured command once, keeping a configured symlink
// so the watcher explicitly follows updates to that path.
func Executable(binary string) (string, Code) {
	path, err := exec.LookPath(binary)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return "", XrayMissing
		}
		return "", XrayStart
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return "", XrayStart
	}
	return path, OK
}

func startXray(ctx context.Context, binary, config string) (*xrayProcess, Code) {
	command, code := xrayCommand(ctx, binary, config, false)
	if code != OK {
		return nil, code
	}
	if err := command.Start(); err != nil {
		return nil, XrayStart
	}
	process := &xrayProcess{command: command, done: make(chan struct{})}
	go func() {
		_ = command.Wait()
		close(process.done)
	}()
	return process, OK
}

func (p *xrayProcess) stop() {
	_ = p.command.Process.Kill()
	<-p.done
}

type socksProxy struct {
	port     int
	password string
}

func newSOCKSProxy() (socksProxy, error) {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return socksProxy{}, err
	}
	port, err := freeLoopbackPort()
	return socksProxy{port: port, password: hex.EncodeToString(random)}, err
}

func freeLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp4", net.JoinHostPort(loopback, "0"))
	if err != nil {
		return 0, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	return port, listener.Close()
}

func (p socksProxy) address() string {
	return net.JoinHostPort(loopback, strconv.Itoa(p.port))
}

func (p socksProxy) waitReady(ctx context.Context, processDone <-chan struct{}) bool {
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-processDone:
			return false
		case <-ticker.C:
			if p.acceptsCredentials(ctx) {
				return true
			}
		}
	}
}

func (p socksProxy) acceptsCredentials(ctx context.Context) bool {
	check, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(check, "tcp4", p.address())
	if err != nil {
		return false
	}
	defer conn.Close()
	deadline, _ := check.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return false
	}
	// Require the password method and complete the SOCKS5 auth handshake.
	if _, err := conn.Write([]byte{5, 1, 2}); err != nil {
		return false
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply != [2]byte{5, 2} {
		return false
	}
	auth := []byte{1, byte(len(socksUser))}
	auth = append(auth, socksUser...)
	auth = append(auth, byte(len(p.password)))
	auth = append(auth, p.password...)
	if _, err := conn.Write(auth); err != nil {
		return false
	}
	_, err = io.ReadFull(conn, reply[:])
	return err == nil && reply == [2]byte{1, 0}
}
