package dns

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// hedgeDelay is how long an upstream may take before the next one is asked
// too. A warm DoH connection answers in tens of milliseconds and a new one
// (TCP and TLS through the tunnel) in a few hundred.
var hedgeDelay = time.Second

// failover asks a list of upstreams for one answer. It starts with the one
// that answered last and returns the first answer. When an upstream fails,
// the next is asked at once; when it is slow, the next is asked after
// hedgeDelay as well, without giving up on it.
//
// Waiting for each in turn is not enough: an upstream whose packets are
// dropped (common for one address through a VPN) gives no error until the
// query's time limit, which would leave none for the others.
type failover struct {
	last atomic.Int32 // the index that answered last; out of range means 0
}

// ask calls try for upstream i, for each of n upstreams as needed; name(i)
// labels its errors.
func (f *failover) ask(ctx context.Context, n int, name func(i int) string, try func(ctx context.Context, i int) ([]byte, error)) ([]byte, error) {
	if n == 0 {
		return nil, errors.New("no upstreams")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // stops the slower ones once one answers

	type result struct {
		i      int
		answer []byte
		err    error
	}
	results := make(chan result, n) // never blocks a sender
	order := f.order(n)
	started, pending := 0, 0
	next := func() {
		i := order[started]
		started++
		pending++
		go func() {
			answer, err := try(ctx, i)
			results <- result{i, answer, err}
		}()
	}
	next()
	hedge := time.NewTimer(hedgeDelay)
	defer hedge.Stop()

	var errs []error
	for pending > 0 {
		select {
		case r := <-results:
			pending--
			if r.err == nil {
				f.last.Store(int32(r.i)) //nolint:gosec // i < n, a handful of upstreams
				return r.answer, nil
			}
			errs = append(errs, fmt.Errorf("%s: %w", name(r.i), r.err))
			if started < n && ctx.Err() == nil {
				next()
				hedge.Reset(hedgeDelay)
			}
		case <-hedge.C:
			if started < n {
				next()
				hedge.Reset(hedgeDelay)
			}
		}
	}
	return nil, errors.Join(errs...)
}

// order is 0..n-1 with the upstream that answered last first.
func (f *failover) order(n int) []int {
	first := int(f.last.Load())
	if first < 0 || first >= n {
		first = 0
	}
	order := []int{first}
	for i := range n {
		if i != first {
			order = append(order, i)
		}
	}
	return order
}
