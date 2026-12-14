package handler

import (
	"bytes"
	"testing"

	"github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/tngf/pkg/context"
)

// A global RAN ID hit must not let another AMF adopt the UE, update its
// state or deliver NAS to it. Same class as free5gc/free5gc#1494 (N3IWF).
func TestDownlinkNASTransportAMFOwnership(t *testing.T) {
	nas := []byte{0x7e, 0x00, 0x41}
	for i, tc := range []struct {
		name       string
		ueAmfID    int64
		msgAmfID   int64
		otherAMF   bool
		noOwner    bool
		wantAccept bool
	}{
		{name: "other AMF adopts unassigned UE", ueAmfID: context.AmfUeNgapIdUnspecified, msgAmfID: 91, otherAMF: true},
		{name: "other AMF with colliding AMF ID", ueAmfID: 77, msgAmfID: 77, otherAMF: true},
		{name: "owning AMF assigns AMF ID", ueAmfID: context.AmfUeNgapIdUnspecified, msgAmfID: 77, wantAccept: true},
		{name: "owning AMF matching AMF ID", ueAmfID: 77, msgAmfID: 77, wantAccept: true},
		{name: "owning AMF unmatched AMF ID", ueAmfID: 77, msgAmfID: 91},
		{name: "UE without owning AMF", ueAmfID: context.AmfUeNgapIdUnspecified, msgAmfID: 77, noOwner: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ranID := int64(4300 + i*10)
			owner := &context.TNGFAMF{}
			sender := owner
			if tc.otherAMF {
				sender = &context.TNGFAMF{}
			}
			ue := &context.TNGFUe{
				RanUeNgapId:                  ranID,
				AmfUeNgapId:                  tc.ueAmfID,
				SignallingIPsecSAEstablished: true,
			}
			if !tc.noOwner {
				ue.AMF = owner
			}
			self := context.TNGFSelf()
			self.UePool.Store(ranID, ue)
			t.Cleanup(func() { self.DeleteTngfUe(ranID) })

			ambr := &ie.UEAggregateMaximumBitRate{}
			allowedNSSAI := &ie.AllowedNSSAI{}
			HandleDownlinkNASTransport(sender, &ngapMessage.DownlinkNASTransport{
				AMFUENGAPID:               &ie.AMFUENGAPID{Value: tc.msgAmfID},
				RANUENGAPID:               &ie.RANUENGAPID{Value: ranID},
				NASPDU:                    &ie.NASPDU{Value: nas},
				IndexToRFSP:               &ie.IndexToRFSP{Value: 9},
				UEAggregateMaximumBitRate: ambr,
				AllowedNSSAI:              allowedNSSAI,
			})

			cached := append([]byte{0, byte(len(nas))}, nas...)
			if tc.wantAccept {
				if ue.AmfUeNgapId != tc.msgAmfID {
					t.Errorf("AmfUeNgapId = %d, want %d", ue.AmfUeNgapId, tc.msgAmfID)
				}
				if !bytes.Equal(ue.TemporaryCachedNASMessage, cached) {
					t.Errorf("cached NAS = %v, want %v", ue.TemporaryCachedNASMessage, cached)
				}
				if ue.IndexToRfsp != 9 || ue.Ambr != ambr || ue.AllowedNssai != allowedNSSAI {
					t.Error("owning AMF state update was not applied")
				}
				return
			}
			if ue.AmfUeNgapId != tc.ueAmfID {
				t.Errorf("AmfUeNgapId = %d, want unchanged %d", ue.AmfUeNgapId, tc.ueAmfID)
			}
			if ue.TemporaryCachedNASMessage != nil {
				t.Errorf("NAS cached for a rejected message: %v", ue.TemporaryCachedNASMessage)
			}
			if ue.IndexToRfsp != 0 || ue.Ambr != nil || ue.AllowedNssai != nil {
				t.Error("rejected message updated UE state")
			}
		})
	}
}
