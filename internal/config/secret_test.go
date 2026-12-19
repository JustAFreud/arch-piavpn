package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// The secret must not appear however it is printed or logged.
func TestSecretNeverPrints(t *testing.T) {
	const value = "hunter2"
	s := NewSecret(value)
	holder := struct {
		Password Secret
		Nested   *PIA
	}{s, &PIA{Password: s}}

	var outputs []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T %v"} {
		outputs = append(outputs, fmt.Sprintf(verb, s), fmt.Sprintf(verb, holder), fmt.Sprintf(verb, *holder.Nested))
	}
	j, err := json.Marshal(holder)
	if err != nil {
		t.Fatal(err)
	}
	outputs = append(outputs, string(j))

	var logBuf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&logBuf, nil), slog.NewJSONHandler(&logBuf, nil)} {
		slog.New(h).Info("test", "secret", s, "holder", holder)
	}
	outputs = append(outputs, logBuf.String())
	// Called directly, not only through fmt (found by the security
	// validation: the methods were never called on their own).
	text, _ := s.MarshalText()
	outputs = append(outputs, s.String(), s.GoString(), fmt.Stringer(s).String(), s.LogValue().String(), string(text))

	for _, out := range outputs {
		if strings.Contains(out, value) || strings.Contains(out, fmt.Sprintf("%x", value)) {
			t.Errorf("secret leaked in output: %q", out)
		}
	}
	if s.Value() != value {
		t.Error("Value() must return the real secret")
	}
}
