package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"strings"
	"unicode"
)

// maxSecretSize caps secret files; real values are far smaller, and the cap
// stops a mistaken path (a log file, a device) from being read into memory.
const maxSecretSize = 4096

const redacted = "[redacted]"

// Secret holds a credential. It never prints its value: fmt, slog and JSON
// all see "[redacted]". Use Value to get the real string.
//
// The value sits behind a pointer on purpose: in some error paths fmt prints
// nested structs field by field without calling Format, and it prints nested
// pointers as addresses, never their contents.
type Secret struct{ value *string }

// NewSecret wraps a value: from a secret file, from PIA, or from the state file.
func NewSecret(v string) Secret { return Secret{value: &v} }

// Value returns the secret itself. Call it only where the value is sent.
func (s Secret) Value() string {
	if s.value == nil {
		return ""
	}
	return *s.value
}

// IsSet reports whether the secret has a value.
func (s Secret) IsSet() bool { return s.Value() != "" }

// String implements fmt.Stringer.
func (s Secret) String() string { return redacted }

// GoString implements fmt.GoStringer (the %#v verb).
func (s Secret) GoString() string { return redacted }

// Format implements fmt.Formatter, so no verb (%d, %x, ...) can print the
// unexported field through reflection.
func (s Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements slog.LogValuer.
func (s Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalText implements encoding.TextMarshaler (used by JSON encoding too).
func (s Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// readSecret reads one secret file. path must be absolute. The returned
// warning is non-empty when the file is readable by other users on the host.
func readSecret(fsys fs.FS, path string) (value, warning string, err error) {
	if !strings.HasPrefix(path, "/") {
		return "", "", fmt.Errorf("path %q must be absolute", path)
	}
	f, err := fsys.Open(strings.TrimPrefix(path, "/"))
	if err != nil {
		return "", "", explainOpenError(path, err)
	}
	defer func() { _ = f.Close() }()

	if info, statErr := f.Stat(); statErr == nil {
		if !info.Mode().IsRegular() {
			return "", "", fmt.Errorf("%s is not a regular file", path)
		}
		if info.Mode().Perm()&0o077 != 0 {
			warning = fmt.Sprintf("%s is readable by other users on the host (mode %04o); "+
				"run 'make secrets' or 'chmod 0400' it", path, info.Mode().Perm())
		}
	}

	data, err := io.ReadAll(io.LimitReader(f, maxSecretSize+1))
	if err != nil {
		return "", "", fmt.Errorf("reading %s: %w", path, err)
	}
	if len(data) > maxSecretSize {
		return "", "", fmt.Errorf("%s is larger than %d bytes; is this the right file?", path, maxSecretSize)
	}
	// Editors usually add a trailing newline; anything else is kept exactly.
	value = strings.TrimRight(string(data), "\r\n")
	if value == "" {
		return "", "", fmt.Errorf("%s is empty", path)
	}
	if strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return "", "", fmt.Errorf("%s contains a line break or control character; it must hold one line", path)
	}
	return value, warning, nil
}

func explainOpenError(path string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s not found: check the secrets section of compose.yaml and that the file exists on the host", path)
	case errors.Is(err, fs.ErrPermission):
		// The container has no CAP_DAC_OVERRIDE, so even root can only read
		// files it owns. This is the usual cause on first setup.
		return fmt.Errorf("%s: permission denied: on the host the file must be owned by root with mode 0400; run 'make secrets' "+
			"(or 'sudo chown root:root FILE && sudo chmod 0400 FILE')", path)
	default:
		return fmt.Errorf("opening %s: %w", path, err)
	}
}
