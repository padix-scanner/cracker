package t1110001

import (
	"context"
	"math/rand"
	"time"
)

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func jitter(d time.Duration) time.Duration {
	// ±50% randomization — spraying tools do this to look human
	if d == 0 {
		return 0
	}
	half := d / 2
	return d - half + time.Duration(rand.Int63n(int64(half)))
}
