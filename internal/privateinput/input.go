// Package privateinput reads a single value from an operator's private input.
package privateinput

import (
	"errors"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxSize = 64 << 10

var ErrInvalid = errors.New("invalid private input")

func ReadFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", ErrInvalid
	}
	file, err := os.Open(path)
	if err != nil {
		return "", ErrInvalid
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", ErrInvalid
	}
	return Read(file)
}

func Read(input io.Reader) (string, error) {
	data, err := io.ReadAll(io.LimitReader(input, MaxSize+1))
	if err != nil || len(data) > MaxSize {
		return "", ErrInvalid
	}
	line := strings.TrimSpace(string(data))
	if line == "" || !utf8.ValidString(line) || strings.IndexFunc(line, unicode.IsControl) >= 0 {
		return "", ErrInvalid
	}
	return line, nil
}
