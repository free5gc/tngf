package handler

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/tngf/pkg/context"
	"github.com/free5gc/tngf/pkg/radius/handler"
)

func listenRadius(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := conn.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	return conn
}

func redirectionAMF(t *testing.T, name string) *context.TNGFAMF {
	t.Helper()
	self := context.TNGFSelf()
	amf := self.NewTngfAmf(t.Name()+name, nil)
	amf.AMFName = &ie.AMFName{Value: aper.PrintableString(name)}
	t.Cleanup(func() { self.DeleteTngfAmf(amf.SCTPAddr) })
	return amf
}

func TestDownlinkNASTransportAMFRedirection(t *testing.T) {
	const ranID, idA, idB, unset = int64(4500), int64(77), int64(91), context.AmfUeNgapIdUnspecified
	self := context.TNGFSelf()
	tngfConn, ueConn := listenRadius(t), listenRadius(t)

	type mutate = func(ue *context.TNGFUe, a, b *context.TNGFAMF)
	for _, tc := range []struct {
		name       string
		ueAmfID    int64
		oldAMF     string
		setup      mutate
		noAmfID    bool
		emptyNAS   bool
		wantAccept bool
	}{
		{name: "before A assigned an ID", ueAmfID: unset, oldAMF: "amf-a", wantAccept: true},
		{name: "after A sent authentication", ueAmfID: idA, oldAMF: "amf-a", wantAccept: true},
		{
			name: "A lists the UE", ueAmfID: idA, oldAMF: "amf-a", wantAccept: true,
			setup: func(ue *context.TNGFUe, a, _ *context.TNGFAMF) { a.TngfUeList[ranID] = ue },
		},
		{name: "no Old AMF", ueAmfID: idA},
		{name: "Old AMF is not the serving AMF", ueAmfID: idA, oldAMF: "amf-c"},
		{name: "Old AMF names the sender", ueAmfID: idA, oldAMF: "amf-b"},
		{name: "missing AMF UE NGAP ID", ueAmfID: idA, oldAMF: "amf-a", noAmfID: true},
		{name: "empty NAS", ueAmfID: idA, oldAMF: "amf-a", emptyNAS: true},
		{
			name: "RADIUS session no longer bound", ueAmfID: idA, oldAMF: "amf-a",
			setup: func(ue *context.TNGFUe, _, _ *context.TNGFAMF) { ue.RadiusSession.ThisUE = nil },
		},
		{
			name: "missing RADIUS connection", ueAmfID: idA, oldAMF: "amf-a",
			setup: func(ue *context.TNGFUe, _, _ *context.TNGFAMF) { ue.RadiusConnection.Conn = nil },
		},
		{
			name: "security key received", ueAmfID: idA, oldAMF: "amf-a",
			setup: func(ue *context.TNGFUe, _, _ *context.TNGFAMF) { ue.Ktngf = []byte{1} },
		},
		{
			name: "IPsec established", ueAmfID: idA, oldAMF: "amf-a",
			setup: func(ue *context.TNGFUe, _, _ *context.TNGFAMF) { ue.SignallingIPsecSAEstablished = true },
		},
		{
			name: "initial context setup", ueAmfID: idA, oldAMF: "amf-a",
			setup: func(ue *context.TNGFUe, _, _ *context.TNGFAMF) { ue.RadiusSession.State = handler.InitialContextSetup },
		},
		{
			name: "sender without name", ueAmfID: idA, oldAMF: "amf-a",
			setup: func(_ *context.TNGFUe, _, b *context.TNGFAMF) { b.AMFName = nil },
		},
		{
			name: "sender with empty name", ueAmfID: idA, oldAMF: "amf-a",
			setup: func(_ *context.TNGFUe, _, b *context.TNGFAMF) { b.AMFName.Value = "" },
		},
		{
			name: "sender shares the owner name", ueAmfID: idA, oldAMF: "amf-a",
			setup: func(_ *context.TNGFUe, _, b *context.TNGFAMF) { b.AMFName.Value = "amf-a" },
		},
		{
			name: "owner not pooled", ueAmfID: idA, oldAMF: "amf-a",
			setup: func(_ *context.TNGFUe, a, _ *context.TNGFAMF) { self.DeleteTngfAmf(a.SCTPAddr) },
		},
		{
			name: "sender not pooled", ueAmfID: idA, oldAMF: "amf-a",
			setup: func(_ *context.TNGFUe, _, b *context.TNGFAMF) { self.DeleteTngfAmf(b.SCTPAddr) },
		},
		{
			name: "sender without UE list", ueAmfID: idA, oldAMF: "amf-a",
			setup: func(_ *context.TNGFUe, _, b *context.TNGFAMF) { b.TngfUeList = nil },
		},
		{
			name: "owner lists another UE", ueAmfID: idA, oldAMF: "amf-a",
			setup: func(_ *context.TNGFUe, a, _ *context.TNGFAMF) { a.TngfUeList[ranID] = &context.TNGFUe{} },
		},
		{
			name: "sender lists another UE", ueAmfID: idA, oldAMF: "amf-a",
			setup: func(_ *context.TNGFUe, _, b *context.TNGFAMF) { b.TngfUeList[ranID] = &context.TNGFUe{} },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			amfA, amfB := redirectionAMF(t, "amf-a"), redirectionAMF(t, "amf-b")
			// The state the RADIUS handler leaves after sending the Initial UE Message.
			ue := &context.TNGFUe{
				RanUeNgapId:   ranID,
				AmfUeNgapId:   tc.ueAmfID,
				AMF:           amfA,
				RadiusSession: &context.RadiusSession{State: handler.EAP5GNAS, Auth: make([]byte, 16)},
				RadiusConnection: &context.UDPSocketInfo{
					Conn:     tngfConn,
					TNGFAddr: tngfConn.LocalAddr().(*net.UDPAddr),
					UEAddr:   ueConn.LocalAddr().(*net.UDPAddr),
				},
			}
			ue.RadiusSession.ThisUE = ue
			if tc.setup != nil {
				tc.setup(ue, amfA, amfB)
			}
			self.UePool.Store(ranID, ue)
			t.Cleanup(func() { self.DeleteTngfUe(ranID) })

			send := func(amf *context.TNGFAMF, amfID int64, oldAMF string, nas []byte) {
				msg := &ngapMessage.DownlinkNASTransport{
					AMFUENGAPID: &ie.AMFUENGAPID{Value: amfID},
					RANUENGAPID: &ie.RANUENGAPID{Value: ranID},
					NASPDU:      &ie.NASPDU{Value: nas},
				}
				if oldAMF != "" {
					msg.OldAMF = &ie.AMFName{Value: aper.PrintableString(oldAMF)}
				}
				if tc.noAmfID {
					msg.AMFUENGAPID = nil
				}
				HandleDownlinkNASTransport(amf, msg)
			}
			// check verifies uplink routing state (serving AMF and ID) and the NAS sent over RADIUS (nil: none).
			check := func(owner *context.TNGFAMF, amfID int64, nas []byte) {
				t.Helper()
				if ue.AMF != owner || ue.AmfUeNgapId != amfID {
					t.Errorf("serving AMF/ID wrong: ID = %d, want %d", ue.AmfUeNgapId, amfID)
				}
				// The handler sends synchronously, so a marker sent now arrives after anything it sent.
				end := []byte("end")
				if _, err := tngfConn.WriteToUDP(end, ue.RadiusConnection.UEAddr); err != nil {
					t.Fatal(err)
				}
				if err := ueConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 1024)
				read := func() []byte {
					n, err := ueConn.Read(buf)
					if err != nil {
						t.Fatal(err)
					}
					return buf[:n]
				}
				got := read()
				if nas != nil {
					if !bytes.Contains(got, nas) {
						t.Errorf("NAS %v not delivered", nas)
						return
					}
					got = read()
				}
				if !bytes.Equal(got, end) {
					t.Error("unexpected RADIUS message")
				}
			}
			nas := func(n byte) []byte { return []byte{0x7e, 0x00, n} }

			first := nas(1)
			if tc.emptyNAS {
				first = nil
			}
			entryA, entryB := amfA.TngfUeList[ranID], amfB.TngfUeList[ranID]
			send(amfB, idB, tc.oldAMF, first)
			if !tc.wantAccept {
				check(amfA, tc.ueAmfID, nil)
				if amfA.TngfUeList[ranID] != entryA || amfB.TngfUeList[ranID] != entryB {
					t.Error("rejected message changed per-AMF membership")
				}
				return
			}
			check(amfB, idB, first)
			if amfA.TngfUeList[ranID] != nil || amfB.TngfUeList[ranID] != ue {
				t.Error("per-AMF membership wrong")
			}

			send(amfA, idA, "", nas(2)) // the old AMF no longer owns the UE
			check(amfB, idB, nil)
			send(amfB, idA, "amf-a", nas(3)) // the owner cannot change its ID
			check(amfB, idB, nil)
			send(amfB, idB, "amf-b", nas(4)) // Old AMF cannot name the sender
			check(amfB, idB, nil)
			send(amfB, idB, "amf-a", nas(5))
			check(amfB, idB, nas(5))
		})
	}
}

// NGAP dispatches messages for distinct UEs concurrently on the same pair of AMFs.
func TestDownlinkNASTransportConcurrentRedirection(t *testing.T) {
	self := context.TNGFSelf()
	amfA, amfB := redirectionAMF(t, "amf-a"), redirectionAMF(t, "amf-b")
	conn, client := listenRadius(t), listenRadius(t)
	path := &context.UDPSocketInfo{Conn: conn, UEAddr: client.LocalAddr().(*net.UDPAddr)}
	ues := make([]*context.TNGFUe, 50)
	for i := range ues {
		ranID := int64(4700 + i)
		ues[i] = &context.TNGFUe{
			RanUeNgapId:      ranID,
			AmfUeNgapId:      int64(i),
			AMF:              amfA,
			RadiusConnection: path,
		}
		ues[i].RadiusSession = &context.RadiusSession{State: handler.EAP5GNAS, ThisUE: ues[i], Auth: make([]byte, 16)}
		amfA.TngfUeList[ranID] = ues[i]
		self.UePool.Store(ranID, ues[i])
		t.Cleanup(func() { self.DeleteTngfUe(ranID) })
	}

	var wg sync.WaitGroup
	for i, ue := range ues {
		wg.Go(func() {
			HandleDownlinkNASTransport(amfB, &ngapMessage.DownlinkNASTransport{
				AMFUENGAPID: &ie.AMFUENGAPID{Value: int64(100 + i)},
				RANUENGAPID: &ie.RANUENGAPID{Value: ue.RanUeNgapId},
				NASPDU:      &ie.NASPDU{Value: []byte{1}},
				OldAMF:      &ie.AMFName{Value: "amf-a"},
			})
		})
		wg.Go(func() { amfB.FindUeByAmfUeNgapID(int64(100 + i)) })
	}
	wg.Wait()

	if len(amfA.TngfUeList) != 0 || len(amfB.TngfUeList) != len(ues) {
		t.Errorf("membership = %d/%d, want 0/%d", len(amfA.TngfUeList), len(amfB.TngfUeList), len(ues))
	}
	for i, ue := range ues {
		if ue.AMF != amfB || ue.AmfUeNgapId != int64(100+i) {
			t.Errorf("UE %d not moved", i)
		}
	}
}

func TestDownlinkNASTransportOldAMFNamesSender(t *testing.T) {
	const ranID = int64(4600)
	self := context.TNGFSelf()
	amf := &context.TNGFAMF{AMFName: &ie.AMFName{Value: "amf-a"}}
	ue := &context.TNGFUe{AMF: amf, AmfUeNgapId: context.AmfUeNgapIdUnspecified, SignallingIPsecSAEstablished: true}
	self.UePool.Store(ranID, ue)
	t.Cleanup(func() { self.DeleteTngfUe(ranID) })

	HandleDownlinkNASTransport(amf, &ngapMessage.DownlinkNASTransport{
		AMFUENGAPID: &ie.AMFUENGAPID{Value: 77},
		RANUENGAPID: &ie.RANUENGAPID{Value: ranID},
		NASPDU:      &ie.NASPDU{Value: []byte{1}},
		OldAMF:      &ie.AMFName{Value: "amf-a"},
	})
	if ue.AmfUeNgapId != context.AmfUeNgapIdUnspecified || ue.TemporaryCachedNASMessage != nil {
		t.Error("message with a self-referencing Old AMF was applied")
	}
}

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
