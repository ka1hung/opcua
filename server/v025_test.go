package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ka1hung/opcua"
	"github.com/ka1hung/opcua/id"
	"github.com/ka1hung/opcua/server"
	"github.com/ka1hung/opcua/ua"
	"github.com/ka1hung/opcua/uasc"
)

// Variables of the Server object the server computes itself are not
// writable: a write of ServerDiagnostics.EnabledFlag answered Good and
// changed nothing (#1).
func TestServerVariablesAreNotWritable(t *testing.T) {
	f := newFixture(t)
	c, err := f.client(t, ua.SecurityPolicyURIBasic256Sha256, "admin", "secret")
	require.NoError(t, err)
	nid := ua.NewNumericNodeID(0, id.Server_ServerDiagnostics_EnabledFlag)
	require.Equal(t, ua.StatusBadNotWritable, write(t, c, nid, true))
	require.Equal(t, false, read(t, c, nid).Value.Value())
}

func newSub(t *testing.T, c *opcua.Client) *opcua.Subscription {
	t.Helper()
	ch := make(chan *opcua.PublishNotificationData, 1024)
	sub, err := c.Subscribe(context.Background(), &opcua.SubscriptionParameters{Interval: time.Second}, ch)
	require.NoError(t, err)
	return sub
}

// monitor asks for n items of one variable; it returns the ids of those
// created and how many got Bad_TooManyMonitoredItems.
func monitor(t *testing.T, f *fixture, sub *opcua.Subscription, n int) (ids []uint32, refused int) {
	t.Helper()
	reqs := make([]*ua.MonitoredItemCreateRequest, n)
	for i := range reqs {
		reqs[i] = opcua.NewMonitoredItemCreateRequestWithDefaults(f.id("ReadOnly"), ua.AttributeIDValue, uint32(i))
	}
	resp, err := sub.Monitor(context.Background(), ua.TimestampsToReturnBoth, reqs...)
	require.NoError(t, err)
	for _, r := range resp.Results {
		switch r.StatusCode {
		case ua.StatusOK:
			ids = append(ids, r.MonitoredItemID)
		case ua.StatusBadTooManyMonitoredItems:
			refused++
		default:
			t.Fatalf("status %v", r.StatusCode)
		}
	}
	return ids, refused
}

// MaxMonitoredItems bounds all sessions together, and deleted items,
// subscriptions and sessions make room again.
func TestMaxMonitoredItemsOfServer(t *testing.T) {
	f := newFixture(t, server.SetLimits(server.Limits{MaxMonitoredItems: 1000}))
	c1, c2 := f.anon(t), f.anon(t)
	_, refused := monitor(t, f, newSub(t, c1), 600)
	require.Zero(t, refused)
	sub2 := newSub(t, c2)
	ids, refused := monitor(t, f, sub2, 600)
	require.Len(t, ids, 400)
	require.Equal(t, 200, refused)

	_, err := sub2.Unmonitor(context.Background(), ids[:50]...)
	require.NoError(t, err)
	_, refused = monitor(t, f, sub2, 60)
	require.Equal(t, 10, refused, "50 deleted items make room for 50")

	require.NoError(t, c1.Close(context.Background()))
	_, refused = monitor(t, f, sub2, 610)
	require.Equal(t, 10, refused, "a closed session gives back its 600")

	require.NoError(t, sub2.Cancel(context.Background()))
	_, refused = monitor(t, f, newSub(t, c2), 1001)
	require.Equal(t, 1, refused, "a deleted subscription gives back its items")
}

// MaxMonitoredItemsPerSession bounds the subscriptions of one session
// together; other sessions are not affected, and a transferred
// subscription counts for the session it went to.
func TestMaxMonitoredItemsPerSession(t *testing.T) {
	f := newFixture(t, server.SetLimits(server.Limits{MaxMonitoredItemsPerSession: 100}))
	c1, c2 := f.anon(t), f.anon(t)
	a, b := newSub(t, c1), newSub(t, c1)
	_, refused := monitor(t, f, a, 70)
	require.Zero(t, refused)
	_, refused = monitor(t, f, b, 70)
	require.Equal(t, 40, refused)
	other := newSub(t, c2)
	_, refused = monitor(t, f, other, 80)
	require.Zero(t, refused)

	err := c2.Send(context.Background(), &ua.TransferSubscriptionsRequest{SubscriptionIDs: []uint32{a.SubscriptionID}}, func(r ua.Response) error {
		require.Equal(t, ua.StatusOK, r.(*ua.TransferSubscriptionsResponse).Results[0].StatusCode)
		return nil
	})
	require.NoError(t, err)
	_, refused = monitor(t, f, b, 71)
	require.Equal(t, 1, refused, "the 70 transferred items no longer count")
	_, refused = monitor(t, f, other, 1)
	require.Equal(t, 1, refused, "they count for the new session")
}

// Without the options there is no limit beyond the one per subscription.
func TestMonitoredItemsUnlimitedByDefault(t *testing.T) {
	d := server.DefaultLimits()
	require.Zero(t, d.MaxMonitoredItems)
	require.Zero(t, d.MaxMonitoredItemsPerSession)
}

func TestSessionInfoSecurity(t *testing.T) {
	f := newFixture(t)
	f.anon(t)
	_, err := f.client(t, ua.SecurityPolicyURIBasic256Sha256, "admin", "secret")
	require.NoError(t, err)
	got := map[string]ua.MessageSecurityMode{}
	for _, s := range f.srv.Stats().Sessions {
		got[s.SecurityPolicyURI] = s.SecurityMode
	}
	require.Equal(t, map[string]ua.MessageSecurityMode{
		ua.SecurityPolicyURINone:           ua.MessageSecurityModeNone,
		ua.SecurityPolicyURIBasic256Sha256: ua.MessageSecurityModeSignAndEncrypt,
	}, got)
}

// A session that does not log in is closed after ActivationTimeout and
// frees its place, also when the client keeps trying; a session that
// logged in stays.
func TestSessionNotActivatedIsClosed(t *testing.T) {
	f := newFixture(t, server.SetLimits(server.Limits{MaxSessions: 2, ActivationTimeout: 1500 * time.Millisecond}))
	good := f.anon(t)

	ctx := context.Background()
	c, err := opcua.NewClient(f.ep, opcua.AutoReconnect(false))
	require.NoError(t, err)
	require.NoError(t, c.Dial(ctx))
	t.Cleanup(func() { _ = c.Close(ctx) })
	cfg := &uasc.SessionConfig{
		ClientDescription: &ua.ApplicationDescription{ApplicationName: ua.NewLocalizedText("bad")},
		SessionTimeout:    time.Hour,
		UserIdentityToken: &ua.UserNameIdentityToken{PolicyID: "wrong", UserName: "admin", Password: []byte("wrong")},
	}
	sess, err := c.CreateSession(ctx, cfg)
	require.NoError(t, err)
	require.Error(t, c.ActivateSession(ctx, sess))
	require.Len(t, f.srv.Stats().Sessions, 2)

	require.Eventually(t, func() bool {
		_ = c.ActivateSession(ctx, sess) // retries do not extend it
		return len(f.srv.Stats().Sessions) == 1
	}, 6*time.Second, 100*time.Millisecond)
	require.True(t, f.srv.Stats().Sessions[0].Activated)
	require.Equal(t, true, read(t, good, f.id("ReadOnly")).Value.Value())
	f.anon(t) // there is room again
}
