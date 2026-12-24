package context_test

import (
	"testing"

	"github.com/free5gc/ngap/ie"
	tngfContext "github.com/free5gc/tngf/pkg/context"
)

func newRemovableUe() *tngfContext.TNGFUe {
	ue := tngfContext.TNGFSelf().NewTngfUe()
	ue.TNGFIKESecurityAssociation = &tngfContext.IKESecurityAssociation{}
	return ue
}

func TestTNGFUeRemoveDeletesRadiusSession(t *testing.T) {
	self := tngfContext.TNGFSelf()
	const id = "test-calling-station-id"

	ue := newRemovableUe()
	ue.RadiusSession = self.NewRadiusSession(id)

	if _, ok := self.RadiusSessionPoolLoad(id); !ok {
		t.Fatal("session should be in the pool before Remove")
	}
	ue.Remove()
	if _, ok := self.RadiusSessionPoolLoad(id); ok {
		t.Fatal("RadiusSessionPool entry still present after Remove")
	}
}

func TestTNGFUeRemoveKeepsNewerRadiusSession(t *testing.T) {
	self := tngfContext.TNGFSelf()
	const id = "test-calling-station-id-reconnect"

	ue := newRemovableUe()
	ue.RadiusSession = self.NewRadiusSession(id)
	// UE reconnects: a new session replaces the old one under the same key.
	newer := self.NewRadiusSession(id)

	ue.Remove()
	got, ok := self.RadiusSessionPoolLoad(id)
	if !ok || got != newer {
		t.Fatal("Remove deleted a newer session that belongs to a reconnected UE")
	}
	self.DeleteRadiusSession(id)
}

func TestTNGFUeRemoveWithoutRadiusSession(t *testing.T) {
	ue := newRemovableUe()
	ue.Remove() // must not panic when RadiusSession is nil
}

func TestTNGFUeRemoveClearsTEIDsWithIncompleteSession(t *testing.T) {
	self := tngfContext.TNGFSelf()
	ue := newRemovableUe()
	t.Cleanup(func() { self.DeleteTngfUe(ue.RanUeNgapId) })
	established, err := ue.CreatePDUSession(1, ie.SNSSAI{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ue.CreatePDUSession(2, ie.SNSSAI{}); err != nil {
		t.Fatal(err)
	}

	teid := self.NewTEID(ue)
	if teid == 0 {
		t.Fatal("could not allocate TEID")
	}
	t.Cleanup(func() { self.DeleteTEID(teid) })
	established.GTPConnection = &tngfContext.GTPConnectionInfo{IncomingTEID: teid}

	ue.Remove()
	if _, ok := self.AllocatedUETEIDLoad(teid); ok {
		t.Fatal("removed UE's TEID is still registered")
	}
}
