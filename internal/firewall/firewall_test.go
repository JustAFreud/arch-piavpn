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

func TestApplyThenCheckIsClean(t *testing.T) {
	nft := &fakeNFT{live: liveFixture(t)}
	fw := New(nft)
	if err := fw.Apply(context.Background(), goldenSpecs["full"]); err != nil {
		t.Fatal(err)
	}
	if p := fw.Check(context.Background()); len(p) != 0 {
		t.Errorf("problems right after apply: %v", p)
	}
	if fw.Spec().ForwardedPort != 47000 {
		t.Error("Spec() does not return the applied spec")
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
	if p := fw.Check(context.Background()); len(p) != 0 {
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

	if fw.Repair(ctx, log) {
		t.Fatal("repair on an intact table")
	}

	good := nft.live
	nft.live = nil // table deleted
	if p := fw.Check(ctx); len(p) == 0 || !strings.Contains(p[0], "missing") {
		t.Errorf("deleted table not reported: %v", p)
	}
	nft.live = good // simulate nft re-creating it on apply
	before := nft.applies
	nft.live = bytes.Replace(good, []byte(`47000`), []byte(`47001`), 1) // the forwarded port was changed
	if !fw.Repair(ctx, log) {
		t.Fatal("changed table not repaired")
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
