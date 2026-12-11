package message_test

import (
	"testing"

	"github.com/free5gc/sctp"
	ngap_message "github.com/free5gc/tngf/internal/ngap/message"
	"github.com/free5gc/tngf/pkg/context"
	ngap_metrics "github.com/free5gc/util/metrics/ngap"
)

// Regression test for free5gc/free5gc#1418: SendInitialUEMessage used to
// have no return value, so a failure to deliver the Initial UE Message to
// the AMF (for example an SCTP write failure) was only visible in metrics
// and the caller kept the UE context as if the AMF had seen the UE. The
// function must report the failure so the caller can roll the UE back.
func TestSendInitialUEMessageReportsFailure(t *testing.T) {
	setupTestContext()
	nasPdu := []byte{0x7e, 0x00, 0x41, 0x01, 0x02, 0x03}

	t.Run("SCTPWriteFailure", func(t *testing.T) {
		// An invalid descriptor exercises SCTPConn.Write without a live AMF.
		amf := &context.TNGFAMF{SCTPConn: sctp.NewSCTPConn(-1, nil)}
		sent, cause := ngap_message.SendInitialUEMessage(amf, testTNGFUe(), nasPdu)
		if sent || cause != ngap_metrics.SCTP_SOCKET_WRITE_ERR {
			t.Fatalf("SendInitialUEMessage() = (%v, %q), want (false, %q)",
				sent, cause, ngap_metrics.SCTP_SOCKET_WRITE_ERR)
		}
	})

	t.Run("NilAMF", func(t *testing.T) {
		sent, cause := ngap_message.SendInitialUEMessage(nil, testTNGFUe(), nasPdu)
		if sent {
			t.Fatal("SendInitialUEMessage(nil AMF) = true, want false")
		}
		if cause == "" {
			t.Fatal("SendInitialUEMessage(nil AMF) returned an empty cause, want a failure cause")
		}
	})

	t.Run("BuildFailure", func(t *testing.T) {
		ue := testTNGFUe()
		ue.Guti = "bad"
		sent, cause := ngap_message.SendInitialUEMessage(nil, ue, nasPdu)
		if sent {
			t.Fatal("SendInitialUEMessage(unbuildable message) = true, want false")
		}
		if cause != ngap_metrics.NGAP_MSG_BUILD_ERR {
			t.Fatalf("SendInitialUEMessage(unbuildable message) cause = %q, want %q",
				cause, ngap_metrics.NGAP_MSG_BUILD_ERR)
		}
	})
}
