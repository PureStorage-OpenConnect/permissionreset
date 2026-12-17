package nfs41

import (
	"sync"
	"testing"
	"time"
)

// A close whose deadline has already passed must not wait for a busy entry at
// all, so a large pool does not add a tick per entry after the budget is gone.
func TestLockEntryUntilPastDeadlineReturnsImmediately(t *testing.T) {
	var mu sync.RWMutex
	mu.RLock()
	defer mu.RUnlock()
	start := time.Now()
	if lockEntryUntil(&mu, time.Now().Add(-time.Second)) {
		t.Fatal("took a lock that is held")
	}
	if d := time.Since(start); d > lifecycleRetryInterval/2 {
		t.Fatalf("waited %v past an expired deadline", d)
	}
}
