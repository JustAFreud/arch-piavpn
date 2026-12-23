package firewall

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
)

// fakeNFT stands in for the nft binary: "apply" stores nothing, and "list"
// returns whatever live currently holds, so tests can simulate tampering.
type fakeNFT struct {
	live     []byte
	applies  int
	applyErr error
}

func (f *fakeNFT) Run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	switch {
	case len(args) == 2 && args[0] == "-f":
		if f.applyErr != nil {
			return nil, f.applyErr
		}
		if !strings.Contains(stdin, "table inet piavpn {") {
			return nil, errors.New("not a ruleset")
		}
		f.applies++
		return nil, nil
	case len(args) > 0 && args[0] == "-j":
		if f.live == nil {
			return nil, errors.New("No such file or directory")
		}
		return f.live, nil
	}
	return nil, errors.New("unexpected nft call")
}

func liveFixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/live-full.json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// check is checkLocked for a test, which does not hold the lock.
func (f *Firewall) check(ctx context.Context) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.checkLocked(ctx)
}

func TestApplyThenCheckIsClean(t *testing.T) {
	nft := &fakeNFT{live: liveFixture(t)}
	fw := New(nft)
	if err := fw.Apply(context.Background(), goldenSpecs["full"]); err != nil {
		t.Fatal(err)
	}
	if p := fw.check(context.Background()); len(p) != 0 {
		t.Errorf("problems right after apply: %v", p)
	}
	if fw.spec.ForwardedPort != 47000 {
		t.Error("the applied spec is not recorded")
	}
}

// Counters and handles change on their own; that is not drift.
func TestCountersAndHandlesAreNotDrift(t *testing.T) {
	nft := &fakeNFT{live: liveFixture(t)}
	fw := New(nft)
	if err := fw.Apply(context.Background(), goldenSpecs["full"]); err != nil {
		t.Fatal(err)
	}
	nft.live = bytes.ReplaceAll(nft.live, []byte(`"handle": 2`), []byte(`"handle": 97`))
	nft.live = bytes.Replace(nft.live, []byte(`"packets": 0`), []byte(`"packets": 12`), 1)
	if p := fw.check(context.Background()); len(p) != 0 {
		t.Errorf("handle/counter change reported as drift: %v", p)
	}
}

func TestApplyFailsOnBadRulesetOrNFTError(t *testing.T) {
	// The kernel shows a weakened table: Apply must refuse to call it done.
	weak := bytes.Replace(liveFixture(t), []byte(`"policy": "drop"`), []byte(`"policy": "accept"`), 1)
	if err := New(&fakeNFT{live: weak}).Apply(context.Background(), Spec{}); err == nil || !strings.Contains(err.Error(), "invariants") {
		t.Errorf("Apply with a weak live table: err = %v", err)
	}
	if err := New(&fakeNFT{applyErr: errors.New("boom")}).Apply(context.Background(), Spec{}); err == nil {
		t.Error("Apply ignored an nft error")
	}
	if err := New(&fakeNFT{live: liveFixture(t)}).Apply(context.Background(), Spec{InboundPorts: []uint16{0}}); err == nil {
		t.Error("Apply accepted an invalid spec")
	}
}

func TestRepairRestoresATamperedTable(t *testing.T) {
	nft := &fakeNFT{live: liveFixture(t)}
	fw := New(nft)
	ctx := context.Background()
	if err := fw.Apply(ctx, goldenSpecs["full"]); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))

	if repaired, err := fw.Repair(ctx, log); repaired || err != nil {
		t.Fatalf("repair on an intact table: %v, %v", repaired, err)
	}

	good := nft.live
	nft.live = nil // table deleted
	if p := fw.check(ctx); len(p) == 0 || !strings.Contains(p[0], "missing") {
		t.Errorf("deleted table not reported: %v", p)
	}
	nft.live = good // simulate nft re-creating it on apply
	before := nft.applies
	nft.live = bytes.Replace(good, []byte(`47000`), []byte(`47001`), 1) // the forwarded port was changed
	if repaired, err := fw.Repair(ctx, log); !repaired || err != nil {
		t.Fatalf("changed table not repaired: %v, %v", repaired, err)
	}
	if nft.applies != before+1 {
		t.Errorf("repair applied %d times, want 1", nft.applies-before)
	}
	if !strings.Contains(logs.String(), "firewall drift detected") {
		t.Errorf("repair not logged: %s", logs.String())
	}
}

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestVerifyLive(t *testing.T) {
	if p := VerifyLive(context.Background(), &fakeNFT{live: liveFixture(t)}); len(p) != 0 {
		t.Errorf("real ruleset: %v", p)
	}
	if p := VerifyLive(context.Background(), &fakeNFT{}); len(p) != 1 || !strings.Contains(p[0], "missing") {
		t.Errorf("missing table: %v", p)
	}
}

// kernelNFT models the kernel for one apply: "-f" commits the table, and the
// listing shows whichever table is installed (the fixture, with the forwarded
// port standing for which one). The next listing can be made to fail once.
type kernelNFT struct {
	fixture      []byte
	installed    string
	failNextList bool
	commits      []string
}

func (k *kernelNFT) open() bool { return strings.Contains(k.installed, "elements = { 47000 }") }

func (k *kernelNFT) Run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	switch {
	case len(args) == 2 && args[0] == "-f":
		k.installed = stdin
		k.commits = append(k.commits, map[bool]string{true: "port 47000 open", false: "port closed"}[k.open()])
		return nil, nil
	case len(args) > 0 && args[0] == "-j":
		if k.failNextList {
			k.failNextList = false
			return nil, errors.New("fork/exec /usr/sbin/nft: resource temporarily unavailable")
		}
		if k.open() {
			return k.fixture, nil
		}
		return bytes.Replace(k.fixture, []byte("47000"), []byte("47999"), 1), nil
	}
	return nil, errors.New("unexpected nft call")
}

// The transaction commits, then reading it back fails: the kernel holds the
// new table, and the watchdog must keep it, not go back to the older, more
// open one (found by the security validation, V-01).
func TestRepairNeverRestoresAnOlderSpec(t *testing.T) {
	ctx := context.Background()
	k := &kernelNFT{fixture: liveFixture(t)}
	fw := New(k)
	open := goldenSpecs["full"] // the endpoint, bootstrap addresses and forwarded port 47000
	if err := fw.Apply(ctx, open); err != nil {
		t.Fatal(err)
	}

	closed := open
	closed.ForwardedPort, closed.BootstrapIPs = 0, nil
	k.failNextList = true
	if err := fw.Apply(ctx, closed); err == nil {
		t.Fatal("Apply reported success although reading the table back failed")
	}
	if got := fw.spec; got.ForwardedPort != 0 || len(got.BootstrapIPs) != 0 {
		t.Errorf("recorded spec %+v, want the closed spec just asked for", got)
	}

	if _, err := fw.Repair(ctx, discardLogger()); err != nil {
		t.Fatal(err)
	}
	if k.open() {
		t.Errorf("the watchdog re-opened the older table; commits: %v", k.commits)
	}
	if p := fw.check(ctx); len(p) != 0 {
		t.Errorf("problems after the repair: %v", p)
	}
}
