// Package timertest helps tests show that something is garbage collected
// although the runtime still holds the stopped timers that referred to it.
//
// Timer.Stop only marks a timer. The timer stays in the runtime's timer
// heap, with its function and all that refers to, until the runtime drops
// it: at once, after a second or so, or not before the time it was set for,
// depending on the other timers of the program. In a small test it is
// usually soon, so a test that just waits for the garbage collector does
// not notice a reference held by a stopped timer.
package timertest

import (
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// attempts bounds how often RequireCollected tries. An attempt says nothing
// if the runtime drops the stopped timers before the objects would have
// been collected, e.g. because goroutines that use them end late on a busy
// machine.
const attempts = 5

// RequireCollected fails the test unless n objects are garbage collected
// while the runtime still holds stopped timers.
//
// run creates the n objects and gives them up. It calls collected in the
// finalizer of each, and enclose while the timers under test are armed;
// these must be set to more than 30 minutes and less than 3 hours.
func RequireCollected(t *testing.T, n int, run func(enclose, collected func())) {
	t.Helper()
	// One heap for all timers, whichever goroutine arms them.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	var got int
	for i := 0; i < attempts; i++ {
		var ok bool
		if got, ok = attempt(n, run); ok {
			return
		}
	}
	t.Fatalf("%d of %d objects collected while the runtime holds the stopped timers (last of %d attempts)", got, n, attempts)
}

func attempt(n int, run func(enclose, collected func())) (got int, ok bool) {
	var timers []*time.Timer
	add := func(n int, d time.Duration) {
		for i := 0; i < n; i++ {
			timers = append(timers, time.AfterFunc(d, func() {}))
		}
	}
	defer func() {
		for _, tm := range timers {
			tm.Stop()
		}
	}()

	// The runtime drops stopped timers early at the head and the tail of
	// the heap, and when they are more than a quarter of it. So have many
	// timers that fire sooner than those under test, and some that fire
	// later. Now and then it drops all stopped timers; the controls, stopped
	// timers whose functions refer to an object each, tell when.
	var collected, dropped atomic.Int32
	add(2000, 30*time.Minute)
	enclose := func() {
		held := new([64]byte)
		runtime.SetFinalizer(held, func(*[64]byte) { dropped.Add(1) })
		control := time.AfterFunc(75*time.Minute, func() { runtime.KeepAlive(held) })
		add(10, 3*time.Hour)
		control.Stop()
	}
	run(enclose, func() { collected.Add(1) })

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		runtime.GC()
		time.Sleep(20 * time.Millisecond) // for the finalizers
		now := int(collected.Load())
		if dropped.Load() > 0 {
			return got, false
		}
		if got = now; got == n {
			return got, true
		}
	}
	return got, false
}
