package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ka1hung/opcua/id"
	"github.com/ka1hung/opcua/ua"
)

func countRefs(n *Node, refType, target *ua.NodeID, forward bool) int {
	c := 0
	for _, r := range n.refs {
		if r.forward == forward && sameID(r.refType, refType) && sameID(r.target, target) {
			c++
		}
	}
	return c
}

// A node with more references than refIndexMin (a folder of many points)
// still ignores duplicate references and forgets removed ones.
func TestRefIndexDedupAndRemove(t *testing.T) {
	srv := New()
	ns := srv.AddNamespace("urn:test:refindex")
	f, err := srv.AddFolder(ObjectsFolder, ua.NewStringNodeID(ns, "F"), "F")
	require.NoError(t, err)
	n := 2 * refIndexMin
	ids := make([]*ua.NodeID, n)
	for i := range ids {
		ids[i] = ua.NewStringNodeID(ns, fmt.Sprintf("P%d", i))
		_, err := srv.AddVariable(f.ID(), VariableSpec{NodeID: ids[i], BrowseName: ids[i].StringID(), DataType: ua.TypeIDDouble})
		require.NoError(t, err)
	}
	require.NotNil(t, f.refIdx, "index built above refIndexMin")

	organizes := ua.NewNumericNodeID(0, id.Organizes)
	last := ids[n-1]
	// A duplicate, with a differently encoded but equal reference type.
	require.NoError(t, srv.AddReference(f.ID(), ua.NewFourByteNodeID(0, id.Organizes), last))
	require.Equal(t, 1, countRefs(f, organizes, last, true))
	require.Equal(t, 1, countRefs(srv.space.Node(last), organizes, f.ID(), false))

	require.NoError(t, srv.RemoveNode(last))
	require.Zero(t, countRefs(f, organizes, last, true))

	// Added again after removal, the reference comes back.
	_, err = srv.AddVariable(f.ID(), VariableSpec{NodeID: last, BrowseName: last.StringID(), DataType: ua.TypeIDDouble})
	require.NoError(t, err)
	require.Equal(t, 1, countRefs(f, organizes, last, true))
	require.Len(t, f.refs, len(f.refIdx))
}

// Adding variables takes time linear in their number: each one used to scan
// every reference of its parent folder and of BaseDataVariableType, so
// 40,000 points took a minute and 240,000 more than half an hour.
func TestAddVariableScales(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	add := func(n int) time.Duration {
		srv := New()
		ns := srv.AddNamespace("urn:test:scale")
		f, err := srv.AddFolder(ObjectsFolder, ua.NewStringNodeID(ns, "F"), "F")
		require.NoError(t, err)
		start := time.Now()
		for i := 0; i < n; i++ {
			nid := ua.NewStringNodeID(ns, fmt.Sprintf("P%d", i))
			_, err := srv.AddVariable(f.ID(), VariableSpec{NodeID: nid, BrowseName: nid.StringID(), DataType: ua.TypeIDDouble})
			require.NoError(t, err)
		}
		return time.Since(start)
	}
	small, large := add(5000), add(40000)
	// Quadratic growth gives a ratio near 64; linear near 8.
	require.Less(t, large, 25*small+time.Second, "5,000 points %v, 40,000 points %v", small, large)
}

func BenchmarkAddVariable(b *testing.B) {
	srv := New()
	ns := srv.AddNamespace("urn:test:bench")
	f, err := srv.AddFolder(ObjectsFolder, ua.NewStringNodeID(ns, "F"), "F")
	require.NoError(b, err)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		nid := ua.NewStringNodeID(ns, fmt.Sprintf("P%d", i))
		if _, err := srv.AddVariable(f.ID(), VariableSpec{NodeID: nid, BrowseName: nid.StringID(), DataType: ua.TypeIDDouble}); err != nil {
			b.Fatal(err)
		}
	}
}
