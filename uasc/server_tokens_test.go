package uasc

import (
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ka1hung/opcua/internal/timertest"
	"github.com/ka1hung/opcua/ua"
	"github.com/ka1hung/opcua/uacp"
)

func TestReviseLifetime(t *testing.T) {
	require.Equal(t, uint32(3600000), reviseLifetime(0))
	require.Equal(t, uint32(3600000), reviseLifetime(10*3600000))
	require.Equal(t, uint32(1000), reviseLifetime(10))
	require.Equal(t, uint32(30000), reviseLifetime(30000))
}

func TestTokenExpiresAfterLifetimePlusQuarter(t *testing.T) {
	now := time.Now()
	inst := &channelInstance{createdAt: now, revisedLifetime: 4 * time.Second}
	require.False(t, tokenExpired(inst, now.Add(4*time.Second)))
	require.False(t, tokenExpired(inst, now.Add(5*time.Second)))
	require.True(t, tokenExpired(inst, now.Add(5*time.Second+time.Millisecond)))
}

// StopTimers stops the token expiry timer and keeps a later token from
// arming a new one, so a closed channel is not kept reachable by it.
func TestStopTimersStopsTokenExpiry(t *testing.T) {
	s := &SecureChannel{instances: make(map[uint32][]*channelInstance), serverChannelID: 1}
	s.activateServerToken(&channelInstance{secureChannelID: 1, revisedLifetime: time.Hour}, false)
	require.NotNil(t, s.tokens.expiry)

	s.StopTimers()
	require.Nil(t, s.tokens.expiry)
	s.StopTimers() // a second call is harmless

	s.activateServerToken(&channelInstance{secureChannelID: 1, revisedLifetime: time.Hour}, true)
	require.Nil(t, s.tokens.expiry, "no timer after the channel ended")
}

// serverChannel returns a server channel on a loopback connection, and the
// client's end of that connection.
func serverChannel(t *testing.T) (*SecureChannel, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	peer, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer.Close() })
	c, err := l.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	conn, err := uacp.NewConn(c.(*net.TCPConn), nil)
	require.NoError(t, err)
	return &SecureChannel{c: conn, instances: make(map[uint32][]*channelInstance), serverChannelID: 1}, peer
}

func token(s *SecureChannel, lifetime time.Duration) *channelInstance {
	inst := newChannelInstance(s)
	inst.secureChannelID, inst.revisedLifetime = 1, lifetime
	return inst
}

// open reports whether the server has not closed the connection of peer.
func open(t *testing.T, peer net.Conn) bool {
	t.Helper()
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
	_, err := peer.Read(make([]byte, 1))
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// The channel is closed when its newest token expires; a renewal puts that
// off.
func TestTokenExpiryClosesChannel(t *testing.T) {
	const lifetime, grace = 400 * time.Millisecond, 500 * time.Millisecond
	s, peer := serverChannel(t)
	s.activateServerToken(token(s, lifetime), false)
	time.Sleep(lifetime / 2)
	renewed := time.Now()
	s.activateServerToken(token(s, lifetime), true)

	require.NoError(t, peer.SetReadDeadline(time.Now().Add(10*time.Second)))
	_, err := peer.Read(make([]byte, 1))
	require.Error(t, err)
	if ne, ok := err.(net.Error); ok {
		require.False(t, ne.Timeout(), "the channel was not closed")
	}
	require.GreaterOrEqual(t, time.Since(renewed), grace, "closed by the expiry of the renewed token")
}

// An expiry that fires while it is being stopped or replaced does not close
// the channel. It is called here as the timer would, after the fact.
func TestStoppedTokenExpiryDoesNothing(t *testing.T) {
	s, peer := serverChannel(t)
	s.activateServerToken(token(s, time.Hour), false)
	first := s.tokens.expiry
	s.activateServerToken(token(s, time.Hour), true)
	second := s.tokens.expiry
	require.NotSame(t, first, second)

	first.expired()
	first.sc.Store(s) // it read the channel just before the renewal
	first.expired()
	require.True(t, open(t, peer), "the first token was renewed")

	s.StopTimers()
	second.expired()
	second.sc.Store(s) // it read the channel just before StopTimers
	second.expired()
	require.True(t, open(t, peer), "the timers were stopped")
}

// Expiring, renewing and stopping at the same time neither deadlocks nor
// races (run with -race).
func TestTokenExpiryConcurrentStop(t *testing.T) {
	for i := 0; i < 200; i++ {
		s, _ := serverChannel(t)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for n := 0; n < 20; n++ {
				s.activateServerToken(token(s, time.Duration(n)*time.Microsecond), n > 0)
			}
		}()
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(i) * time.Microsecond)
			s.StopTimers()
		}()
		wg.Wait()
		s.instancesMu.Lock()
		require.Nil(t, s.tokens.expiry)
		s.instancesMu.Unlock()
		_ = s.c.Close()
	}
}

// A channel whose timers were stopped is garbage collected, with what the
// callbacks of its Config refer to, though the runtime still has the
// stopped timers. That holds for the timer of a token that was renewed too.
func TestStoppedTimersReleaseChannel(t *testing.T) {
	for _, tc := range []struct {
		name     string
		renewals int
	}{{"issued", 0}, {"renewed", 3}} {
		t.Run(tc.name, func(t *testing.T) {
			const channels = 100
			timertest.RequireCollected(t, channels, func(enclose, collected func()) {
				for i := 0; i < channels; i++ {
					// The channel itself is in a reference cycle, for
					// which finalizers do not run.
					held := new([64]byte)
					runtime.SetFinalizer(held, func(*[64]byte) { collected() })
					s := &SecureChannel{
						instances: make(map[uint32][]*channelInstance), serverChannelID: 1,
						cfg: &Config{AllowedSecurity: func(string, ua.MessageSecurityMode) bool { return held[0] == 0 }},
					}
					for n := 0; n <= tc.renewals; n++ {
						s.activateServerToken(token(s, time.Hour), n > 0)
						enclose()
					}
					s.StopTimers()
				}
			})
		})
	}
}
