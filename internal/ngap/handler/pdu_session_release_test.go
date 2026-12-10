package handler_test

import (
	"testing"

	"github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/sctp"
	"github.com/free5gc/tngf/internal/ngap/handler"
	"github.com/free5gc/tngf/pkg/context"
)

func TestPDUSessionReleaseClearsOnlyReleasedTEIDs(t *testing.T) {
	self := context.TNGFSelf()
	ue := self.NewTngfUe()
	if ue == nil {
		t.Fatal("could not allocate UE")
	}
	t.Cleanup(func() { self.DeleteTngfUe(ue.RanUeNgapId) })
	ue.AmfUeNgapId = 42

	const (
		releasedID int64 = iota + 1
		retainedID
		noGTPID
		noTEID
	)
	for _, id := range []int64{releasedID, retainedID, noGTPID, noTEID} {
		if _, err := ue.CreatePDUSession(id, ie.SNSSAI{}); err != nil {
			t.Fatal(err)
		}
	}
	ue.FindPDUSession(noTEID).GTPConnection = &context.GTPConnectionInfo{}

	teids := make(map[int64]uint32)
	for _, id := range []int64{releasedID, retainedID} {
		teid := self.NewTEID(ue)
		if teid == 0 {
			t.Fatal("could not allocate TEID")
		}
		t.Cleanup(func() { self.DeleteTEID(teid) })
		ue.FindPDUSession(id).GTPConnection = &context.GTPConnectionInfo{IncomingTEID: teid}
		if owner, ok := self.AllocatedUETEIDLoad(teid); !ok || owner != ue {
			t.Fatalf("TEID %d was not registered to the test UE", teid)
		}
		teids[id] = teid
	}

	// A negative descriptor returns an error without opening or writing to a socket.
	amf := &context.TNGFAMF{SCTPConn: sctp.NewSCTPConn(-1, nil)}
	command := &ngapMessage.PDUSessionResourceReleaseCommand{
		AMFUENGAPID: &ie.AMFUENGAPID{Value: ue.AmfUeNgapId},
		RANUENGAPID: &ie.RANUENGAPID{Value: ue.RanUeNgapId},
		PDUSessionResourceToReleaseListRelCmd: &ie.PDUSessionResourceToReleaseListRelCmd{
			List: []ie.PDUSessionResourceToReleaseItemRelCmd{
				{PDUSessionID: &ie.PDUSessionID{Value: releasedID}},
				{PDUSessionID: &ie.PDUSessionID{Value: noGTPID}},
				{PDUSessionID: &ie.PDUSessionID{Value: noTEID}},
			},
		},
	}

	retainedSession := ue.FindPDUSession(retainedID)
	for attempt := 1; attempt <= 2; attempt++ {
		handler.HandlePDUSessionResourceReleaseCommand(amf, command)

		for _, id := range []int64{releasedID, noGTPID, noTEID} {
			if ue.FindPDUSession(id) != nil {
				t.Errorf("release %d: session %d is still registered", attempt, id)
			}
		}
		if _, ok := self.AllocatedUETEIDLoad(teids[releasedID]); ok {
			t.Errorf("release %d: released session's TEID is still registered", attempt)
		}
		if ue.FindPDUSession(retainedID) != retainedSession {
			t.Errorf("release %d: retained session changed", attempt)
		}
		if owner, ok := self.AllocatedUETEIDLoad(teids[retainedID]); !ok || owner != ue {
			t.Errorf("release %d: retained session's TEID changed", attempt)
		}
		if owner, ok := self.UePoolLoad(ue.RanUeNgapId); !ok || owner != ue {
			t.Errorf("release %d: UE is no longer registered", attempt)
		}
	}
}
