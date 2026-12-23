package server_test

import (
	"context"
	"math"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ka1hung/opcua"
	"github.com/ka1hung/opcua/server"
	"github.com/ka1hung/opcua/ua"
)

// startCounter starts a server on port with the variable Counter.
func startCounter(t *testing.T, port int, value int64) (*server.Server, *ua.NodeID) {
	t.Helper()
	srv := server.New(
		server.EndPoint("127.0.0.1", port),
		server.EnableSecurity("None", ua.MessageSecurityModeNone),
		server.EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	id := ua.NewStringNodeID(1, "Counter")
	_, err := srv.AddVariable(server.ObjectsFolder, server.VariableSpec{
		NodeID: id, BrowseName: "Counter", DataType: ua.TypeIDInt64, Value: value,
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start(context.Background()))
	t.Cleanup(func() { _ = srv.Close() })
	return srv, id
}

func connectCounter(t *testing.T, port int, opts ...opcua.Option) *opcua.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := opcua.NewClient(endpointURL(port),
		append([]opcua.Option{opcua.SecurityMode(ua.MessageSecurityModeNone)}, opts...)...)
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

// A client that reconnects to a rebuilt server recreates its subscriptions
// one by one, deleting the old id of each first. With ids that start over
// in every server, that deletes the subscriptions it recreated just before.
func TestSubscriptionsSurviveServerRebuild(t *testing.T) {
	const subs, rebuilds = 8, 3
	port := freePort(t)
	srv, id := startCounter(t, port, 0)
	c := connectCounter(t, port, opcua.AutoReconnect(true), opcua.ReconnectInterval(50*time.Millisecond))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var last [subs]atomic.Int64 // the newest value each subscription got
	for i := range last {
		ch := make(chan *opcua.PublishNotificationData, 16)
		sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 50 * time.Millisecond}, ch)
		require.NoError(t, err)
		res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth,
			opcua.NewMonitoredItemCreateRequestWithDefaults(id, ua.AttributeIDValue, uint32(i)))
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case n := <-ch:
					dc, ok := n.Value.(*ua.DataChangeNotification)
					if !ok {
						continue
					}
					for _, it := range dc.MonitoredItems {
						if v, ok := it.Value.Value.Value().(int64); ok {
							last[i].Store(v)
						}
					}
				}
			}
		}()
	}

	next := int64(0)
	// receiving sets new values until every subscription got one of them.
	receiving := func(when string) {
		t.Helper()
		first := next + 1
		var got int
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
			next++
			require.NoError(t, srv.SetValue(id, next, ua.StatusOK, time.Now()))
			time.Sleep(50 * time.Millisecond)
			got = 0
			for i := range last {
				if last[i].Load() >= first {
					got++
				}
			}
			if got == subs && srv.Stats().Subscriptions == subs {
				return
			}
		}
		t.Fatalf("%s: %d of %d subscriptions get values, the server has %d",
			when, got, subs, srv.Stats().Subscriptions)
	}

	receiving("before the first rebuild")
	for n := 1; n <= rebuilds; n++ {
		require.NoError(t, srv.Close())
		srv, _ = startCounter(t, port, next)
		receiving("after a rebuild")
		// Still so after all of them were recreated.
		receiving("some time after a rebuild")
	}
}

func createSubscription(t *testing.T, c *opcua.Client) uint32 {
	t.Helper()
	var id uint32
	err := c.Send(context.Background(), &ua.CreateSubscriptionRequest{
		RequestedPublishingInterval: 1000, RequestedLifetimeCount: 100, RequestedMaxKeepAliveCount: 10,
	}, func(r ua.Response) error {
		id = r.(*ua.CreateSubscriptionResponse).SubscriptionID
		return nil
	})
	require.NoError(t, err)
	return id
}

// The id of a subscription of an earlier server is unknown to a new one.
func TestSubscriptionIDsOfEarlierServerAreInvalid(t *testing.T) {
	var old []uint32
	for n := 0; n < 3; n++ {
		port := freePort(t)
		srv, _ := startCounter(t, port, 0)
		c := connectCounter(t, port, opcua.AutoReconnect(false))
		var ids []uint32
		for i := 0; i < 8; i++ {
			ids = append(ids, createSubscription(t, c))
		}
		require.NotContains(t, ids, uint32(0))
		if len(old) > 0 {
			var results []ua.StatusCode
			require.NoError(t, c.Send(context.Background(), &ua.DeleteSubscriptionsRequest{SubscriptionIDs: old},
				func(r ua.Response) error {
					results = r.(*ua.DeleteSubscriptionsResponse).Results
					return nil
				}))
			require.Len(t, results, len(old))
			for _, st := range results {
				require.Equal(t, ua.StatusBadSubscriptionIDInvalid, st)
			}
			require.Equal(t, 8, srv.Stats().Subscriptions)
		}
		old = append(old, ids...)
		require.NoError(t, c.Close(context.Background()))
		require.NoError(t, srv.Close())
	}
}

// Subscription ids wrap around past 0, which is not a valid id, and skip
// the ids still in use.
func TestSubscriptionIDsWrapAround(t *testing.T) {
	port := freePort(t)
	srv, _ := startCounter(t, port, 0)
	c := connectCounter(t, port, opcua.AutoReconnect(false))

	server.SetLastSubscriptionID(srv, math.MaxUint32-1)
	require.Equal(t, uint32(math.MaxUint32), createSubscription(t, c))
	require.Equal(t, uint32(1), createSubscription(t, c))
	require.Equal(t, uint32(2), createSubscription(t, c))

	server.SetLastSubscriptionID(srv, math.MaxUint32-1)
	require.Equal(t, uint32(3), createSubscription(t, c), "MaxUint32, 1 and 2 are in use")
}
