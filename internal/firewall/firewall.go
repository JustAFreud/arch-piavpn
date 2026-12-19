package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
	"sync"
)

// Runner runs the nft command. ExecRunner is the real one; tests may fake it.
type Runner interface {
	Run(ctx context.Context, stdin string, args ...string) ([]byte, error)
}

// ExecRunner runs the nft binary.
type ExecRunner struct{ Path string }

// Run implements Runner. nft's error output is included in the error.
func (r ExecRunner) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	path := r.Path
	if path == "" {
		path = "nft"
	}
	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // fixed binary; arguments are built here, not taken from input
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// Firewall owns the piavpn table: it applies a Spec and keeps the live table
// matching it.
type Firewall struct {
	nft Runner

	mu       sync.Mutex
	spec     Spec   // the spec last asked for, which Repair restores
	expected string // normalized live table right after the last apply; "" if unknown
}

// New returns a Firewall that uses nft to change the kernel's ruleset.
func New(nft Runner) *Firewall { return &Firewall{nft: nft} }

// Apply replaces the table with one rendered from spec, in one transaction,
// then reads it back and checks the invariants. On error the kernel may hold
// either table: nft applies all or nothing, but reading the result back can
// fail after it committed. So the spec is recorded first, and the watchdog's
// Repair brings the kernel to it; it never goes back to an older spec, which
// might be more open than the one asked for.
func (f *Firewall) Apply(ctx context.Context, spec Spec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.applyLocked(ctx, spec)
}

func (f *Firewall) applyLocked(ctx context.Context, spec Spec) error {
	script, err := Render(spec)
	if err != nil {
		return err
	}
	f.spec, f.expected = spec, ""
	if _, err := f.nft.Run(ctx, script, "-f", "-"); err != nil {
		return fmt.Errorf("applying firewall: %w", err)
	}
	live, err := f.listLive(ctx)
	if err != nil {
		return err
	}
	if v := Verify(live); len(v) > 0 {
		return fmt.Errorf("applied firewall fails its invariants: %s", strings.Join(v, "; "))
	}
	f.expected, err = normalize(live)
	return err
}

// Spec returns the spec last asked for.
func (f *Firewall) Spec() Spec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.spec
}

func (f *Firewall) listLive(ctx context.Context) ([]byte, error) {
	out, err := f.nft.Run(ctx, "", "-j", "list", "table", "inet", "piavpn")
	if err != nil {
		return nil, fmt.Errorf("reading the live firewall: %w", err)
	}
	return out, nil
}

// VerifyLive reads the live table and checks the kill-switch invariants. It
// needs no state, so a separate process (the health check) can use it.
func VerifyLive(ctx context.Context, nft Runner) []string {
	live, err := nft.Run(ctx, "", "-j", "list", "table", "inet", "piavpn")
	if err != nil {
		return []string{"the piavpn table is missing or unreadable: " + err.Error()}
	}
	return Verify(live)
}

// Check compares the live table with what was applied and checks the
// invariants. It returns a description of each problem; none means intact.
func (f *Firewall) Check(ctx context.Context) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.checkLocked(ctx)
}

func (f *Firewall) checkLocked(ctx context.Context) []string {
	live, err := f.listLive(ctx)
	if err != nil {
		return []string{"the piavpn table is missing or unreadable: " + err.Error()}
	}
	problems := Verify(live)
	got, err := normalize(live)
	if err != nil {
		return append(problems, err.Error())
	}
	if got != f.expected {
		problems = append(problems, "the live table differs from the one piavpn applied")
	}
	return problems
}

// Repair re-applies the table if Check finds a problem. It returns whether
// a repair was needed, and the error if the re-apply failed, so the caller
// can report a repair that keeps failing (the health check shows it). The
// kill switch's watchdog calls it every 30 s (cmd/piavpn). Changes can only
// come from something with NET_ADMIN in this namespace, so every repair is
// logged as an error.
func (f *Firewall) Repair(ctx context.Context, log *slog.Logger) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	problems := f.checkLocked(ctx)
	if len(problems) == 0 {
		return false, nil
	}
	log.Error("firewall drift detected; restoring it", "problems", problems)
	if err := f.applyLocked(ctx, f.spec); err != nil {
		log.Error("restoring the firewall failed; will retry", "err", err)
		return true, err
	}
	log.Info("firewall restored")
	return true, nil
}

// normalize removes what legitimately changes on its own (rule handles,
// counter values, nft version, and the destinations the kernel adds to
// blocked_dst), so two listings of an untouched table compare equal. Maps
// are re-encoded with sorted keys.
func normalize(live []byte) (string, error) {
	var doc any
	if err := json.Unmarshal(live, &doc); err != nil {
		return "", fmt.Errorf("parsing the live firewall: %w", err)
	}
	doc = strip(doc)
	out, err := json.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("encoding the live firewall: %w", err)
	}
	return string(out), nil
}

func strip(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		filled := x["name"] == blockedSet // its elements and count are the kernel's
		for k, val := range x {
			switch {
			case k == "handle", k == "packets", k == "bytes", k == "metainfo":
				continue
			case filled && (k == "elem" || k == "count"):
				continue
			}
			out[k] = strip(val)
		}
		return out
	case []any:
		var out []any
		for _, item := range x {
			if m, ok := item.(map[string]any); ok && len(m) == 1 && m["metainfo"] != nil {
				continue
			}
			out = append(out, strip(item))
		}
		return out
	}
	return v
}
