//go:build linux

package handler_test

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/sctp"
	ngap_message "github.com/free5gc/tngf/internal/ngap/message"
	"github.com/free5gc/tngf/pkg/context"
	"github.com/free5gc/tngf/pkg/radius/handler"
	radius_message "github.com/free5gc/tngf/pkg/radius/message"
)

func TestInitialUEMessageRollbackAndRetry(t *testing.T) {
	session, amf, handle := setupInitialUEMessageTest(t)
	before := uePoolEntries()

	handle(newNASRequest(t, session.CallingStationID, 1))
	if session.ThisUE != nil {
		t.Fatal("failed Initial UE Message left the session bound to a UE")
	}
	assertNoNewUE(t, before)
	if session.State != handler.EAP5GNAS {
		t.Fatal("rollback changed the session state; NAS retry must remain possible")
	}

	// SCTPConn.Write uses sendmsg without ancillary data here. A local datagram
	// socket pair lets us inspect the retry without requiring an SCTP-enabled host.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, fd := range fds {
			if closeErr := unix.Close(fd); closeErr != nil {
				t.Error(closeErr)
			}
		}
	})
	amf.SCTPConn = sctp.NewSCTPConn(fds[0], nil)
	handle(newNASRequest(t, session.CallingStationID, 2))
	ue := session.ThisUE
	if ue == nil {
		t.Fatal("successful retry did not bind a new UE")
	}
	if ue.AMF != amf || ue.RadiusSession != session {
		t.Fatal("successful retry did not preserve UE associations")
	}
	if got, ok := context.TNGFSelf().UePoolLoad(ue.RanUeNgapId); !ok || got != ue {
		t.Fatal("successful retry did not retain the new UE in the pool")
	}
	want, err := ngap_message.BuildInitialUEMessage(ue, testNASPDU(), nil)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fds[1], buf, unix.MSG_DONTWAIT)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatal("retry did not send the expected Initial UE Message")
	}
}

func TestInitialUEMessageConcurrentRollback(t *testing.T) {
	session, _, handle := setupInitialUEMessageTest(t)
	before := uePoolEntries()

	const requests = 8
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(requests)
	done.Add(requests)
	for i := 0; i < requests; i++ {
		// The handler modifies the authenticator attribute, so each request owns
		// its message and backing slices, just as separately decoded packets do.
		request := newNASRequest(t, session.CallingStationID, uint8(i))
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			handle(request)
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()

	if session.ThisUE != nil {
		t.Fatal("concurrent failed sends left a UE bound to the session")
	}
	assertNoNewUE(t, before)
}

func setupInitialUEMessageTest(t *testing.T) (
	*context.RadiusSession, *context.TNGFAMF, func(*radius_message.RadiusMessage),
) {
	t.Helper()
	self := context.TNGFSelf()
	_, an, _, err := handler.UnmarshalEAP5GData(testNASData())
	if err != nil {
		t.Fatal(err)
	}
	session := self.NewRadiusSession(t.Name())
	session.State = handler.EAP5GNAS
	amf := &context.TNGFAMF{
		SCTPConn:        sctp.NewSCTPConn(-1, nil),
		AMFName:         &ie.AMFName{Value: "test-amf"},
		ServedGUAMIList: &ie.ServedGUAMIList{},
		PLMNSupportList: &ie.PLMNSupportList{
			List: []ie.PLMNSupportItem{{
				PLMNIdentity: an.SelectedPLMNID,
			}},
		},
	}
	self.AMFPool.Store(t.Name(), amf)
	before := uePoolEntries()
	t.Cleanup(func() {
		self.DeleteRadiusSession(t.Name())
		self.AMFPool.Delete(t.Name())
		self.UePool.Range(func(key, value interface{}) bool {
			if _, existed := before[key.(int64)]; !existed {
				self.UePool.CompareAndDelete(key, value)
			}
			return true
		})
	})
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 12345}
	return session, amf, func(request *radius_message.RadiusMessage) {
		handler.HandleRadiusAccessRequest(nil, addr, addr, request)
	}
}

func newNASRequest(t *testing.T, stationID string, pktID uint8) *radius_message.RadiusMessage {
	t.Helper()
	eap := &radius_message.EAP{Code: radius_message.EAPCodeResponse, Identifier: pktID}
	eap.EAPTypeData.BuildEAPExpanded(radius_message.VendorID3GPP, radius_message.VendorTypeEAP5G, testNASData())
	payload, err := eap.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	request := &radius_message.RadiusMessage{
		Code:  radius_message.AccessRequest,
		PktID: pktID,
		Auth:  make([]byte, 16),
		Payloads: radius_message.RadiusPayloadContainer{
			{Type: radius_message.TypeCallingStationId, Val: []byte(stationID)},
			{Type: radius_message.TypeEAPMessage, Val: payload},
			{Type: radius_message.TypeMessageAuthenticator, Val: make([]byte, 16)},
		},
	}
	request.Payloads[2].Val = handler.GetMessageAuthenticator(request)
	return request
}

func testNASData() []byte {
	an := []byte{radius_message.ANParametersTypeSelectedPLMNID, 3, 0x02, 0xf8, 0x39}
	data := []byte{radius_message.EAP5GType5GNAS, 0, 0, byte(len(an))}
	data = append(data, an...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(testNASPDU())))
	return append(data, testNASPDU()...)
}

func testNASPDU() []byte {
	return []byte{0x7e, 0x00, 0x41, 0x01, 0x02, 0x03}
}

func uePoolEntries() map[int64]*context.TNGFUe {
	entries := make(map[int64]*context.TNGFUe)
	context.TNGFSelf().UePool.Range(func(key, value interface{}) bool {
		entries[key.(int64)] = value.(*context.TNGFUe)
		return true
	})
	return entries
}

func assertNoNewUE(t *testing.T, before map[int64]*context.TNGFUe) {
	t.Helper()
	after := uePoolEntries()
	if len(after) != len(before) {
		t.Fatalf("UE pool size = %d, want %d after rollback", len(after), len(before))
	}
	for id, ue := range after {
		if before[id] != ue {
			t.Fatalf("UE pool contains an unexpected UE after rollback: %d", id)
		}
	}
}
