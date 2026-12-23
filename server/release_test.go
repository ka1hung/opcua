package server_test

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ka1hung/opcua"
	"github.com/ka1hung/opcua/internal/timertest"
	"github.com/ka1hung/opcua/server"
	"github.com/ka1hung/opcua/ua"
)

// A closed server is garbage collected even after clients connected: the
// token timers of its secure channels must not keep it reachable until
// the token lifetime (up to 75 minutes) has passed, not even while the
// runtime still has the stopped timers.
func TestClosedServerIsCollected(t *testing.T) {
	cert, key := testCert(t, "urn:test:server")
	ccert, ckey := testCert(t, "urn:test:client")
	run := func(enclose, collected func()) {
		port := freePort(t)
		srv := server.New(
			server.Certificate(cert),
			server.PrivateKey(key),
			server.EndPoint("127.0.0.1", port),
			server.EnableSecurity("None", ua.MessageSecurityModeNone),
			server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
			server.EnableAuthMode(ua.UserTokenTypeAnonymous),
		)
		// A Node is not part of a reference cycle, so its finalizer runs
		// once the server that holds it is unreachable; the Server itself
		// is in cycles (its managers point back to it) and is not.
		n, err := srv.AddVariable(server.ObjectsFolder, server.VariableSpec{
			NodeID: ua.NewStringNodeID(1, "Sentinel"), BrowseName: "Sentinel", Value: 1.0,
		})
		require.NoError(t, err)
		runtime.SetFinalizer(n, func(*server.Node) { collected() })
		require.NoError(t, srv.Start(context.Background()))
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		eps, err := opcua.GetEndpoints(ctx, endpointURL(port))
		require.NoError(t, err)

		// A secured session as well: its channel has a token timer too.
		var ep *ua.EndpointDescription
		for _, e := range eps {
			if e.SecurityPolicyURI == ua.SecurityPolicyURIBasic256Sha256 {
				ep = e
			}
		}
		require.NotNil(t, ep)
		c, err := opcua.NewClient(ep.EndpointURL,
			opcua.AutoReconnect(false),
			opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
			opcua.Certificate(ccert), opcua.PrivateKey(ckey), opcua.ApplicationURI("urn:test:client"))
		require.NoError(t, err)
		require.NoError(t, c.Connect(ctx))
		enclose()
		require.NoError(t, c.Close(ctx))

		require.NoError(t, srv.Close())
	}
	for i := 0; i < 5; i++ {
		timertest.RequireCollected(t, 1, run)
	}
}
