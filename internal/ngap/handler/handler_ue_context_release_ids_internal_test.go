//go:build linux

package handler

import (
	"errors"
	"fmt"
	"net"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/sctp"
	"github.com/free5gc/tngf/pkg/context"
)

// A datagram socket pair captures the real handler's encoded NGAP writes without
// requiring an SCTP-enabled kernel or replacing the production send function.
func newReleaseIDTestAMF(t *testing.T) (*context.TNGFAMF, int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, fd := range fds {
			if closeErr := unix.Close(fd); closeErr != nil {
				t.Errorf("close socket: %v", closeErr)
			}
		}
	})
	return &context.TNGFAMF{
		SCTPConn:   sctp.NewSCTPConn(fds[0], nil),
		TngfUeList: make(map[int64]*context.TNGFUe),
	}, fds[1]
}

func TestUEContextReleaseCommandIDPair(t *testing.T) {
	for i, tc := range []struct {
		name           string
		messageID      int64
		remoteMatch    bool
		incomplete     bool
		otherSender    bool
		wantError      bool
		wantRelease    bool
		wantRemoteGone bool
	}{
		{name: "matching pair", messageID: 77, wantRelease: true},
		{name: "inconsistent remote ID with no local match", messageID: 91, wantError: true},
		{
			name:      "inconsistent remote ID belongs to another connection on same AMF",
			messageID: 91, remoteMatch: true, wantError: true, wantRemoteGone: true,
		},
		{
			name:      "local release before IKE and GTP setup completes",
			messageID: 91, remoteMatch: true, incomplete: true, wantError: true, wantRemoteGone: true,
		},
		{name: "other AMF must not trigger local release", messageID: 91, remoteMatch: true, otherSender: true},
		{
			name: "unspecified ID is not an established remote ID", messageID: context.AmfUeNgapIdUnspecified,
			remoteMatch: true, wantError: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			self := context.TNGFSelf()
			owner, peerFD := newReleaseIDTestAMF(t)
			other, otherPeerFD := newReleaseIDTestAMF(t)
			baseID := int64(5400 + i*10)
			newUE := func(ranID, amfID int64, amf *context.TNGFAMF, incomplete bool) *context.TNGFUe {
				ue := &context.TNGFUe{
					RanUeNgapId: ranID, AmfUeNgapId: amfID, AMF: amf,
					IPSecInnerIP:   net.IPv4(198, 18, byte(i), byte(ranID-baseID+1)),
					PduSessionList: map[int64]*context.PDUSession{4: nil, 5: {}},
				}
				if !incomplete {
					ue.TNGFIKESecurityAssociation = self.NewIKESecurityAssociation()
					if ue.TNGFIKESecurityAssociation == nil {
						t.Fatal("cannot create IKE SA")
					}
					ue.TNGFIKESecurityAssociation.ThisUE.Store(ue)
					ue.PduSessionList = map[int64]*context.PDUSession{
						5: {GTPConnection: &context.GTPConnectionInfo{IncomingTEID: uint32(ranID)}},
					}
					self.AllocatedUETEID.Store(uint32(ranID), ue)
				}
				ue.RadiusSession = self.NewRadiusSession(fmt.Sprintf("release-id-test-%d", ranID))
				amf.TngfUeList[ranID] = ue
				self.UePool.Store(ranID, ue)
				self.AllocatedUEIPAddress.Store(ue.IPSecInnerIP.String(), ue)
				t.Cleanup(ue.Remove)
				return ue
			}
			target := newUE(baseID, 77, owner, false)
			foreign := newUE(baseID+1, tc.messageID, other, false)
			var remote *context.TNGFUe
			if tc.remoteMatch {
				remote = newUE(baseID+2, tc.messageID, owner, tc.incomplete)
			}
			sender := owner
			if tc.otherSender {
				sender, peerFD = other, otherPeerFD
			}

			HandleUEContextReleaseCommand(sender, &ngapMessage.UEContextReleaseCommand{
				UENGAPIDs: &ie.UENGAPIDs{Choice: &ie.UENGAPIDPair{
					RANUENGAPID: &ie.RANUENGAPID{Value: baseID},
					AMFUENGAPID: &ie.AMFUENGAPID{Value: tc.messageID},
				}},
				Cause: buildCause(&ie.CauseRadioNetwork{Value: ie.CauseRadioNetworkPresentUserInactivity}),
			})

			checkUE := func(ue *context.TNGFUe, gone bool) {
				t.Helper()
				_, inPool := self.UePoolLoad(ue.RanUeNgapId)
				_, inAMF := ue.AMF.TngfUeList[ue.RanUeNgapId]
				_, hasIP := self.AllocatedUEIPAddress.Load(ue.IPSecInnerIP.String())
				_, hasRadius := self.RadiusSessionPool.Load(ue.RadiusSession.CallingStationID)
				if inPool == gone || inAMF == gone || hasIP == gone || hasRadius == gone {
					t.Errorf("UE %d cleanup: pool=%v AMF=%v IP=%v RADIUS=%v, want gone=%v",
						ue.RanUeNgapId, inPool, inAMF, hasIP, hasRadius, gone)
				}
				if ue.TNGFIKESecurityAssociation != nil {
					_, hasIKE := self.IKESALoad(ue.TNGFIKESecurityAssociation.LocalSPI)
					_, hasTEID := self.AllocatedUETEID.Load(uint32(ue.RanUeNgapId))
					if hasIKE == gone || hasTEID == gone {
						t.Errorf("UE %d cleanup: IKE=%v TEID=%v, want gone=%v", ue.RanUeNgapId, hasIKE, hasTEID, gone)
					}
				}
			}
			checkUE(target, tc.wantRelease)
			checkUE(foreign, false)
			if remote != nil {
				checkUE(remote, tc.wantRemoteGone)
			}
			if target.AmfUeNgapId != 77 {
				t.Error("received remote ID overwrote the target UE's stored ID")
			}

			buffer := make([]byte, 65535)
			n, _, err := unix.Recvfrom(peerFD, buffer, unix.MSG_DONTWAIT)
			if tc.otherSender {
				if !errors.Is(err, unix.EAGAIN) {
					t.Fatalf("unexpected reply to non-owning AMF: n=%d err=%v", n, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("missing NGAP reply: %v", err)
			}
			decoded, err := ngapMessage.Parse(buffer[:n])
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantError {
				indication, ok := decoded.(*ngapMessage.ErrorIndication)
				if !ok {
					t.Fatalf("reply is %T, want ErrorIndication", decoded)
				}
				if indication.AMFUENGAPID == nil || indication.AMFUENGAPID.Value != tc.messageID ||
					indication.RANUENGAPID == nil || indication.RANUENGAPID.Value != baseID {
					t.Fatal("ErrorIndication must contain the received ID pair")
				}
				if indication.Cause == nil {
					t.Fatal("missing Cause")
				}
				cause, ok := indication.Cause.Choice.(*ie.CauseRadioNetwork)
				if !ok || cause.Value != ie.CauseRadioNetworkPresentInconsistentRemoteUENGAPID {
					t.Fatalf("unexpected Cause: %+v", indication.Cause.Choice)
				}
			} else if _, ok := decoded.(*ngapMessage.UEContextReleaseComplete); !ok {
				t.Fatalf("reply is %T, want UEContextReleaseComplete", decoded)
			}
			if _, _, extraErr := unix.Recvfrom(peerFD, buffer, unix.MSG_DONTWAIT); !errors.Is(extraErr, unix.EAGAIN) {
				t.Fatalf("unexpected second NGAP reply: %v", extraErr)
			}
		})
	}
}
