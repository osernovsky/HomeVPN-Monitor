package probe

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
)

// BinaryIdentity is local coordination data. The digest distinguishes two
// builds even if both binaries print the same version.
type BinaryIdentity struct {
	Path   string
	Digest [sha256.Size]byte
}

func Identify(ctx context.Context, binary string) (BinaryIdentity, Code) {
	executable, code := Executable(binary)
	if code != OK {
		return BinaryIdentity{}, code
	}
	path, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return BinaryIdentity{}, XrayStart
	}
	file, err := os.Open(path)
	if err != nil {
		return BinaryIdentity{}, XrayStart
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() {
		return BinaryIdentity{}, XrayValidation
	}
	hash := sha256.New()
	buffer := make([]byte, 128<<10)
	for {
		if ctx.Err() != nil {
			return BinaryIdentity{}, cancelledOr(ctx, XrayValidation)
		}
		n, readErr := file.Read(buffer)
		_, _ = hash.Write(buffer[:n])
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return BinaryIdentity{}, XrayValidation
		}
	}
	after, err := os.Stat(path)
	current, linkErr := filepath.EvalSymlinks(executable)
	if err != nil || linkErr != nil || current != path || !os.SameFile(before, after) ||
		before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		return BinaryIdentity{}, XrayValidation
	}
	var result BinaryIdentity
	result.Path = path
	copy(result.Digest[:], hash.Sum(nil))
	return result, OK
}
