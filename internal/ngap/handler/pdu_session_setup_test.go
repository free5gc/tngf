package handler //nolint:testpackage // Directly exercise the private transfer handler without opening a GTP socket.

import (
	"net"
	"slices"
	"testing"

	"github.com/wmnsk/go-gtp/gtpv1"

	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	ngap_message "github.com/free5gc/tngf/internal/ngap/message"
	"github.com/free5gc/tngf/pkg/context"
	ike_message "github.com/free5gc/tngf/pkg/ike/message"
)

const setupTestUPF = "192.0.2.23"

func TestPDUSessionSetupRejectsIncompleteFlows(t *testing.T) {
	flow := setupTestFlow(9)
	tests := []struct {
		name  string
		flows []ie.QosFlowSetupRequestItem
	}{
		{name: "missing QFI", flows: []ie.QosFlowSetupRequestItem{flow, {
			QosFlowLevelQosParameters: flow.QosFlowLevelQosParameters,
		}}},
		{name: "missing QoS parameters", flows: []ie.QosFlowSetupRequestItem{flow, {
			QosFlowIdentifier: &ie.QosFlowIdentifier{Value: 10},
		}}},
		{name: "empty list"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ue := setupTestUE(t)
			session, err := ue.CreatePDUSession(1, ie.SNSSAI{})
			if err != nil {
				t.Fatal(err)
			}

			ok, response := handlePDUSessionResourceSetupRequestTransfer(ue, session, setupTestTransfer(test.flows))
			if ok {
				t.Error("accepted an incomplete QoS flow setup")
			}
			if len(session.QosFlows) != 0 || len(session.QFIList) != 0 || session.GTPConnection != nil {
				t.Error("incomplete setup changed QoS or allocated GTP resources")
			}
			checkSetupProtocolCause(t, response, ie.CauseProtocolPresentTransferSyntaxError)
		})
	}
}

func TestInitialContextSetupContinuesAfterTransferDecodeFailure(t *testing.T) {
	ue := setupTestUE(t)
	existing, err := ue.CreatePDUSession(1, ie.SNSSAI{})
	if err != nil {
		t.Fatal(err)
	}
	transfer := setupTestTransfer([]ie.QosFlowSetupRequestItem{setupTestFlow(9)})
	wire := aper.NewPerBitData(nil)
	if err = transfer.Write(wire); err != nil {
		t.Fatal(err)
	}
	validTransfer := aper.OctetString(wire.Bytes())
	emptyTransfer := aper.OctetString{}

	HandleInitialContextSetupRequest(nil, &ngapMessage.InitialContextSetupRequest{
		AMFUENGAPID:               &ie.AMFUENGAPID{Value: ue.AmfUeNgapId},
		RANUENGAPID:               &ie.RANUENGAPID{Value: ue.RanUeNgapId},
		GUAMI:                     &ie.GUAMI{},
		AllowedNSSAI:              &ie.AllowedNSSAI{},
		UESecurityCapabilities:    &ie.UESecurityCapabilities{},
		SecurityKey:               &ie.SecurityKey{},
		UEAggregateMaximumBitRate: &ie.UEAggregateMaximumBitRate{},
		PDUSessionResourceSetupListCxtReq: &ie.PDUSessionResourceSetupListCxtReq{
			List: []ie.PDUSessionResourceSetupItemCxtReq{
				{
					PDUSessionID: &ie.PDUSessionID{Value: 1}, SNSSAI: &ie.SNSSAI{},
					PDUSessionResourceSetupRequestTransfer: &emptyTransfer,
				},
				{
					PDUSessionID: &ie.PDUSessionID{Value: 2}, SNSSAI: &ie.SNSSAI{},
					PDUSessionResourceSetupRequestTransfer: &validTransfer,
				},
			},
		},
	})

	pending := ue.TemporaryPDUSessionSetupData
	if pending == nil || !slices.Equal(pending.UnactivatedPDUSession, []int64{2}) {
		t.Fatal("only the later, valid session should be queued")
	}
	if ue.PduSessionList[1] != existing {
		t.Error("the existing session was replaced or removed")
	}
	session := ue.PduSessionList[2]
	if session == nil || session.GTPConnection == nil || session.GTPConnection.IncomingTEID == 0 ||
		!slices.Equal(session.QFIList, []uint8{9}) || session.QosFlows[9] == nil {
		t.Fatal("valid session did not retain its GTP and QoS configuration")
	}
	failed := pending.FailedListCxtRes.List
	if len(failed) != 1 || failed[0].PDUSessionID.Value != 1 ||
		failed[0].PDUSessionResourceSetupUnsuccessfulTransfer == nil {
		t.Fatalf("unexpected failed sessions: %+v", failed)
	}
	checkSetupProtocolCause(t, *failed[0].PDUSessionResourceSetupUnsuccessfulTransfer,
		ie.CauseProtocolPresentTransferSyntaxError)
}

func TestStandalonePDUSessionSetupIsolatesDecodeFailure(t *testing.T) {
	const validID, rejectedID = 1, 2
	ue := setupTestUE(t)
	tngf := context.TNGFSelf()
	gateway := tngf.IPSecGatewayAddress
	tngf.IPSecGatewayAddress = "192.0.2.25"
	t.Cleanup(func() { tngf.IPSecGatewayAddress = gateway })
	ue.IPSecInnerIP = net.IPv4(192, 0, 2, 24)
	// Let the accepted session queue a Child SA request, without sending a datagram.
	ue.IKEConnection = &context.UDPSocketInfo{Conn: new(net.UDPConn)}
	ue.TNGFIKESecurityAssociation = &context.IKESecurityAssociation{
		LocalSPI: 1, RemoteSPI: 2,
		EncryptionAlgorithm: &ike_message.Transform{
			TransformType: ike_message.TypeEncryptionAlgorithm, TransformID: ike_message.ENCR_AES_CBC,
		},
		IntegrityAlgorithm: &ike_message.Transform{
			TransformType: ike_message.TypeIntegrityAlgorithm, TransformID: ike_message.AUTH_HMAC_SHA1_96,
		},
		SK_er: make([]byte, 16),
		SK_ar: make([]byte, 20),
	}

	transfer := setupTestTransfer([]ie.QosFlowSetupRequestItem{setupTestFlow(9)})
	wire := aper.NewPerBitData(nil)
	if err := transfer.Write(wire); err != nil {
		t.Fatal(err)
	}
	validTransfer := aper.OctetString(wire.Bytes())
	emptyTransfer := aper.OctetString{}
	validNAS := &ie.NASPDU{Value: aper.OctetString{0x2e, validID}}
	rejectedNAS := &ie.NASPDU{Value: aper.OctetString{0x2e, rejectedID}}

	HandlePDUSessionResourceSetupRequest(&context.TNGFAMF{}, &ngapMessage.PDUSessionResourceSetupRequest{
		AMFUENGAPID: &ie.AMFUENGAPID{Value: ue.AmfUeNgapId},
		RANUENGAPID: &ie.RANUENGAPID{Value: ue.RanUeNgapId},
		PDUSessionResourceSetupListSUReq: &ie.PDUSessionResourceSetupListSUReq{
			List: []ie.PDUSessionResourceSetupItemSUReq{
				{
					PDUSessionID: &ie.PDUSessionID{Value: validID}, SNSSAI: &ie.SNSSAI{},
					PDUSessionNASPDU: validNAS, PDUSessionResourceSetupRequestTransfer: &validTransfer,
				},
				{
					PDUSessionID: &ie.PDUSessionID{Value: rejectedID}, SNSSAI: &ie.SNSSAI{},
					PDUSessionNASPDU: rejectedNAS, PDUSessionResourceSetupRequestTransfer: &emptyTransfer,
				},
			},
		},
	})

	if !slices.Equal(ue.TemporaryCachedNASMessage, []byte{0, 2, 0x2e, validID}) {
		t.Errorf("cached NAS envelope = %x, want accepted session's NAS", ue.TemporaryCachedNASMessage)
	}
	pending := ue.TemporaryPDUSessionSetupData
	if pending == nil || !slices.Equal(pending.UnactivatedPDUSession, []int64{validID}) {
		t.Fatal("only the valid session should be queued")
	}
	session := ue.FindPDUSession(validID)
	if session == nil || session.GTPConnection == nil || !slices.Equal(session.QFIList, []uint8{9}) {
		t.Fatal("valid session lost its GTP or QoS configuration")
	}
	if _, exists := ue.PduSessionList[rejectedID]; exists {
		t.Error("rejected session remained in the UE session map")
	}
	teid := session.GTPConnection.IncomingTEID
	if owner, found := tngf.AllocatedUETEIDLoad(teid); !found || owner != ue {
		t.Error("valid session's TEID mapping was not preserved")
	}
	tngf.AllocatedUETEID.Range(func(key, owner any) bool {
		if owner == ue && key != teid {
			t.Errorf("unexpected additional TEID mapping for the UE: %v", key)
			unexpectedTEID := key.(uint32)
			tngf.DeleteTEID(unexpectedTEID)
			tngf.TEIDGenerator.FreeID(int64(unexpectedTEID))
		}
		return true
	})

	response, err := ngap_message.BuildPDUSessionResourceSetupResponse(ue, pending.SetupListSURes,
		pending.FailedListSURes, nil)
	if err != nil {
		t.Fatal(err)
	}
	pdu, body, err := ngapMessage.ParseMessageType(response)
	if err != nil {
		t.Fatal(err)
	}
	decoded, ok := pdu.(*ngapMessage.PDUSessionResourceSetupResponse)
	if !ok {
		t.Fatalf("unexpected NGAP response type %T", pdu)
	}
	if err = decoded.UnmarshalBinary(body); err != nil {
		t.Fatal(err)
	}
	if decoded.PDUSessionResourceFailedToSetupListSURes == nil {
		t.Fatal("response omitted the failed-session list")
	}
	failed := decoded.PDUSessionResourceFailedToSetupListSURes.List
	if len(failed) != 1 || failed[0].PDUSessionID.Value != rejectedID ||
		failed[0].PDUSessionResourceSetupUnsuccessfulTransfer == nil {
		t.Fatalf("unexpected failed sessions: %+v", failed)
	}
	checkSetupProtocolCause(t, *failed[0].PDUSessionResourceSetupUnsuccessfulTransfer,
		ie.CauseProtocolPresentTransferSyntaxError)
}

func setupTestUE(t *testing.T) *context.TNGFUe {
	t.Helper()
	self := context.TNGFSelf()
	ue := &context.TNGFUe{
		RanUeNgapId:      100,
		AmfUeNgapId:      101,
		PduSessionList:   make(map[int64]*context.PDUSession),
		RadiusSession:    &context.RadiusSession{},
		RadiusConnection: &context.UDPSocketInfo{Conn: new(net.UDPConn)},
	}
	self.UePool.Store(ue.RanUeNgapId, ue)
	// Reuse an in-memory tunnel so the test never opens a GTP socket.
	self.GTPConnectionWithUPFStore(setupTestUPF, new(gtpv1.UPlaneConn))
	t.Cleanup(func() {
		for _, session := range ue.PduSessionList {
			if connection := session.GTPConnection; connection != nil {
				self.DeleteTEID(connection.IncomingTEID)
				self.TEIDGenerator.FreeID(int64(connection.IncomingTEID))
			}
		}
		self.DeleteGTPConnection(setupTestUPF)
		self.DeleteTngfUe(ue.RanUeNgapId)
	})
	return ue
}

func setupTestFlow(qfi int64) ie.QosFlowSetupRequestItem {
	return ie.QosFlowSetupRequestItem{
		QosFlowIdentifier: &ie.QosFlowIdentifier{Value: qfi},
		QosFlowLevelQosParameters: &ie.QosFlowLevelQosParameters{
			QosCharacteristics: &ie.QosCharacteristics{
				Choice: &ie.NonDynamic5QIDescriptor{FiveQI: &ie.FiveQI{Value: 9}},
			},
			AllocationAndRetentionPriority: &ie.AllocationAndRetentionPriority{
				PriorityLevelARP:        &ie.PriorityLevelARP{Value: 8},
				PreEmptionCapability:    &ie.PreEmptionCapability{},
				PreEmptionVulnerability: &ie.PreEmptionVulnerability{},
			},
		},
	}
}

func setupTestTransfer(flows []ie.QosFlowSetupRequestItem) ie.PDUSessionResourceSetupRequestTransfer {
	return ie.PDUSessionResourceSetupRequestTransfer{
		ProtocolIEs: &ie.ProtocolIEContainerPDUSessionResourceSetupRequestTransferIEs{
			List: []ie.PDUSessionResourceSetupRequestTransferIEs{
				{PDUSessionAggregateMaximumBitRate: &ie.PDUSessionAggregateMaximumBitRate{
					PDUSessionAggregateMaximumBitRateDL: &ie.BitRate{Value: 1000000},
					PDUSessionAggregateMaximumBitRateUL: &ie.BitRate{Value: 1000000},
				}},
				{ULNGUUPTNLInformation: &ie.UPTransportLayerInformation{Choice: &ie.GTPTunnel{
					TransportLayerAddress: &ie.TransportLayerAddress{
						Value: aper.BitString{Bytes: []byte{192, 0, 2, 23}, BitLength: 32},
					},
					GTPTEID: &ie.GTPTEID{Value: aper.OctetString{0, 0, 0, 1}},
				}}},
				{PDUSessionType: &ie.PDUSessionType{}},
				{QosFlowSetupRequestList: &ie.QosFlowSetupRequestList{List: flows}},
			},
		},
	}
}

func checkSetupProtocolCause(t *testing.T, response []byte, want aper.Enumerated) {
	t.Helper()
	var transfer ie.PDUSessionResourceSetupUnsuccessfulTransfer
	if err := transfer.Read(aper.NewPerBitData(response)); err != nil {
		t.Fatalf("decoding unsuccessful transfer: %v", err)
	}
	if transfer.Cause == nil {
		t.Fatal("unsuccessful transfer has no cause")
	}
	cause, ok := transfer.Cause.Choice.(*ie.CauseProtocol)
	if !ok || cause.Value != want {
		t.Errorf("unsuccessful cause = %+v, want protocol cause %d", transfer.Cause.Choice, want)
	}
}
