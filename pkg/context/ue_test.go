package context_test

import (
	"testing"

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
