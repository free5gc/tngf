package handler

import (
	"os"
	"testing"

	"github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/sctp"
	"github.com/free5gc/tngf/pkg/context"
)

// Regression for free5gc/free5gc#1427. A global RAN ID hit must not
// authorize a release on behalf of another AMF.
func TestUEContextReleaseCommandAMFOwnership(t *testing.T) {
	const amfID int64 = 77
	pair := func(id int64) ie.UENGAPIDsAlt {
		return &ie.UENGAPIDPair{
			RANUENGAPID: &ie.RANUENGAPID{Value: id},
			AMFUENGAPID: &ie.AMFUENGAPID{Value: amfID},
		}
	}
	// The release-complete write goes to a pipe-backed SCTP conn and
	// fails harmlessly; the release itself still proceeds.
	newAMF := func(t *testing.T) *context.TNGFAMF {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if closeErr := r.Close(); closeErr != nil {
				t.Logf("close pipe reader: %v", closeErr)
			}
			if closeErr := w.Close(); closeErr != nil {
				t.Logf("close pipe writer: %v", closeErr)
			}
		})
		return &context.TNGFAMF{
			SCTPConn:   sctp.NewSCTPConn(int(w.Fd()), nil),
			TngfUeList: make(map[int64]*context.TNGFUe),
		}
	}
	newUE := func(ranID int64, owner *context.TNGFAMF) *context.TNGFUe {
		ue := &context.TNGFUe{
			RanUeNgapId:                ranID,
			AmfUeNgapId:                amfID,
			AMF:                        owner,
			TNGFIKESecurityAssociation: &context.IKESecurityAssociation{},
		}
		if owner != nil {
			owner.TngfUeList[ranID] = ue
		}
		context.TNGFSelf().UePool.Store(ranID, ue)
		return ue
	}

	for i, tc := range []struct {
		name            string
		ids             func(ranID int64) ie.UENGAPIDsAlt
		otherSender     bool
		unattached      bool
		senderCollision bool
		wantReleased    bool // the UE named by the message is released
		wantSenderUE    bool // the sender's own colliding UE is released instead
	}{
		{name: "pair/other AMF", ids: pair, otherSender: true},
		{name: "pair/other AMF with colliding sender UE", ids: pair, otherSender: true, senderCollision: true},
		{name: "pair/owning AMF", ids: pair, wantReleased: true},
		{name: "pair/no owner", ids: pair, unattached: true},
		{name: "pair/fallback to owner", ids: func(id int64) ie.UENGAPIDsAlt { return pair(id + 1) }, wantReleased: true},
		{
			name:         "pair/no RAN ID fallback to owner",
			ids:          func(int64) ie.UENGAPIDsAlt { return &ie.UENGAPIDPair{AMFUENGAPID: &ie.AMFUENGAPID{Value: amfID}} },
			wantReleased: true,
		},
		{name: "AMF ID/owner", ids: func(int64) ie.UENGAPIDsAlt { return &ie.AMFUENGAPID{Value: amfID} }, wantReleased: true},
		{
			name:        "AMF ID/other AMF",
			ids:         func(int64) ie.UENGAPIDsAlt { return &ie.AMFUENGAPID{Value: amfID} },
			otherSender: true,
		},
		{
			name:            "AMF ID/other AMF with colliding sender UE",
			ids:             func(int64) ie.UENGAPIDsAlt { return &ie.AMFUENGAPID{Value: amfID} },
			otherSender:     true,
			senderCollision: true,
			wantSenderUE:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ranID := int64(4200 + i*10)
			self := context.TNGFSelf()
			owner := newAMF(t)
			var ueOwner *context.TNGFAMF
			if !tc.unattached {
				ueOwner = owner
			}
			ue := newUE(ranID, ueOwner)
			t.Cleanup(func() { self.DeleteTngfUe(ranID) })

			sender := owner
			var senderUE *context.TNGFUe
			if tc.otherSender {
				sender = newAMF(t)
				if tc.senderCollision {
					senderUE = newUE(ranID+5, sender)
					t.Cleanup(func() { self.DeleteTngfUe(ranID + 5) })
				}
			}

			HandleUEContextReleaseCommand(sender, &ngapMessage.UEContextReleaseCommand{
				UENGAPIDs: &ie.UENGAPIDs{Choice: tc.ids(ranID)},
				Cause:     buildCause(&ie.CauseRadioNetwork{Value: ie.CauseRadioNetworkPresentUserInactivity}),
			})

			if _, ok := self.UePoolLoad(ranID); ok == tc.wantReleased {
				t.Errorf("UE in pool = %v, want released = %v", ok, tc.wantReleased)
			}
			if !tc.wantReleased && ue.AMF != ueOwner {
				t.Error("handler changed the AMF association of a UE it must not release")
			}
			if senderUE != nil {
				if _, ok := self.UePoolLoad(senderUE.RanUeNgapId); ok == tc.wantSenderUE {
					t.Errorf("sender UE in pool = %v, want released = %v", ok, tc.wantSenderUE)
				}
			}
		})
	}
}
