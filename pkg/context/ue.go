package context

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	gtpv1 "github.com/wmnsk/go-gtp/gtpv1"

	nasie "github.com/free5gc/nas/ie"
	"github.com/free5gc/ngap/ie"
	ike_message "github.com/free5gc/tngf/pkg/ike/message"
)

const (
	AmfUeNgapIdUnspecified int64 = 0xffffffffff
)

const pendingChildSALifetime = 5 * time.Minute

type RadiusSession struct {
	// Serialize NAS requests so UE access cannot overlap an initial-send rollback.
	NASMu sync.Mutex

	CallingStationID string
	State            uint8

	// UE context
	ThisUE *TNGFUe

	// RADIUS Info
	Auth  []byte
	PktId uint8
}

type TNGFUe struct {
	/* UE identity */
	RanUeNgapId      int64
	AmfUeNgapId      int64
	IPAddrv4         string
	IPAddrv6         string
	PortNumber       int32
	TNAPID           uint64
	MaskedIMEISV     *ie.MaskedIMEISV // TS 38.413 9.3.1.54
	Guti             string
	IPSecInnerIP     net.IP
	IPSecInnerIPAddr *net.IPAddr // Used to send UP packets to UE

	/* Relative Context */
	AMF *TNGFAMF
	// NASMu serializes NAS processing while registration can still change the serving AMF
	NASMu sync.Mutex

	/* PDU Session */
	PduSessionList map[int64]*PDUSession // pduSessionId as key

	/* PDU Session Setup Temporary Data */
	TemporaryPDUSessionSetupData *PDUSessionSetupTemporaryData

	/* Temporary cached NAS message */
	// Used when NAS registration accept arrived before
	// UE setup NAS TCP connection with TNGF, and
	// Forward pduSessionEstablishmentAccept to UE after
	// UE send CREATE_CHILD_SA response
	TemporaryCachedNASMessage []byte

	/* Security */
	Ktngf                []uint8                    // 32 bytes (256 bits), value is from NGAP IE "Security Key"
	Ktnap                []uint8                    // 32 bytes (256 bits), value is computed from Ktngf
	Ktipsec              []uint8                    // 32 bytes (256 bits), value is computed from Ktngf
	SecurityCapabilities *ie.UESecurityCapabilities // TS 38.413 9.3.1.86

	/* IKE Security Association */
	TNGFIKESecurityAssociation   *IKESecurityAssociation
	ChildSAMu                    sync.RWMutex
	TNGFChildSecurityAssociation map[uint32]*ChildSecurityAssociation // inbound SPI as key
	SignallingIPsecSAEstablished bool

	// RADIUS Session
	RadiusSession *RadiusSession

	/* Temporary Mapping of two SPIs */
	// Exchange Message ID(including a SPI) and ChildSA(including a SPI)
	// Mapping of Message ID of exchange in IKE and Child SA when creating new child SA
	TemporaryExchangeMsgIDChildSAMapping   map[uint32]*ChildSecurityAssociation // Message ID as a key
	TemporaryExchangeMsgIDChildSAExpiresAt map[uint32]time.Time
	TemporaryExchangeMsgIDChildSAMu        sync.Mutex

	/* NAS IKE Connection */
	IKEConnection *UDPSocketInfo
	/* NAS TCP Connection */
	TCPConnection net.Conn
	// RADIUS Connection
	RadiusConnection *UDPSocketInfo

	/* Others */
	Guami        *ie.GUAMI
	IndexToRfsp  int64
	Ambr         *ie.UEAggregateMaximumBitRate
	AllowedNssai *ie.AllowedNSSAI
	// TODO: This is for RRC, can be deleted.
	RadioCapability                  *ie.UERadioCapability
	CoreNetworkAssistanceInformation *ie.CoreNetworkAssistanceInformationForInactive // TS 38.413 9.3.1.15
	IMSVoiceSupported                int32
	RRCEstablishmentCause            int16
	UserName                         string
	UEIdentity                       *nasie.MobileId5GS
	UEIdentityRaw                    []byte
	TransactionChannels              map[uint32]chan bool // It's for NGAP handler waiting an IKE response
}

type PDUSession struct {
	Id                               int64 // PDU Session ID
	Type                             *ie.PDUSessionType
	Ambr                             *ie.PDUSessionAggregateMaximumBitRate
	Snssai                           ie.SNSSAI
	NetworkInstance                  *ie.NetworkInstance
	SecurityCipher                   bool
	SecurityIntegrity                bool
	MaximumIntegrityDataRateUplink   *ie.MaximumIntegrityProtectedDataRate
	MaximumIntegrityDataRateDownlink *ie.MaximumIntegrityProtectedDataRate
	GTPConnection                    *GTPConnectionInfo
	QFIList                          []uint8
	QosFlows                         map[int64]*QosFlow // QosFlowIdentifier as key
}

type PDUSessionSetupTemporaryData struct {
	// Slice of unactivated PDU session
	UnactivatedPDUSession []int64 // PDUSessionID as content
	// NGAPProcedureCode is used to identify which type of
	// response shall be used
	NGAPProcedureCode ie.ProcedureCode
	// PDU session setup list response
	SetupListCxtRes  *ie.PDUSessionResourceSetupListCxtRes
	FailedListCxtRes *ie.PDUSessionResourceFailedToSetupListCxtRes
	SetupListSURes   *ie.PDUSessionResourceSetupListSURes
	FailedListSURes  *ie.PDUSessionResourceFailedToSetupListSURes
}

type QosFlow struct {
	Identifier int64
	Parameters ie.QosFlowLevelQosParameters
}

type GTPConnectionInfo struct {
	UPFIPAddr           string
	UPFUDPAddr          net.Addr
	IncomingTEID        uint32
	OutgoingTEID        uint32
	UserPlaneConnection *gtpv1.UPlaneConn
}

type IKESecurityAssociation struct {
	CreatedAt time.Time

	// SPI
	RemoteSPI uint64
	LocalSPI  uint64

	// Message ID
	InitiatorMessageID uint32
	ResponderMessageID uint32

	// Message ID validation state
	PeerRequestMessageID uint32
	MessageIDMu          sync.Mutex

	// Transforms for IKE SA
	EncryptionAlgorithm    *ike_message.Transform
	PseudorandomFunction   *ike_message.Transform
	IntegrityAlgorithm     *ike_message.Transform
	DiffieHellmanGroup     *ike_message.Transform
	ExpandedSequenceNumber *ike_message.Transform

	// Used for key generating
	ConcatenatedNonce      []byte
	DiffieHellmanSharedKey []byte

	// Keys
	SK_d  []byte // used for child SA key deriving
	SK_ai []byte // used by initiator for integrity checking
	SK_ar []byte // used by responder for integrity checking
	SK_ei []byte // used by initiator for encrypting
	SK_er []byte // used by responder for encrypting
	SK_pi []byte // used by initiator for IKE authentication
	SK_pr []byte // used by responder for IKE authentication

	// State for IKE_AUTH
	State uint8

	// Temporary data stored for the use in later exchange
	InitiatorID              *ike_message.IdentificationInitiator
	InitiatorCertificate     *ike_message.Certificate
	IKEAuthResponseSA        *ike_message.SecurityAssociation
	TrafficSelectorInitiator *ike_message.TrafficSelectorInitiator
	TrafficSelectorResponder *ike_message.TrafficSelectorResponder
	LastEAPIdentifier        uint8

	// Authentication data
	ResponderSignedOctets []byte
	InitiatorSignedOctets []byte

	// NAT detection
	// If UEIsBehindNAT == true, TNGF should enable NAT traversal and
	// TODO: should support dynamic updating network address (MOBIKE)
	UEIsBehindNAT bool
	// If TNGFIsBehindNAT == true, TNGF should send UDP keepalive periodically
	TNGFIsBehindNAT bool

	// UE context — atomic to allow race-free read from cleanup goroutine
	ThisUE atomic.Pointer[TNGFUe]
}

type ChildSecurityAssociation struct {
	// SPI
	InboundSPI  uint32 // TNGF Specify
	OutboundSPI uint32 // Non-3GPP UE Specify

	// Associated XFRM interface
	XfrmIface netlink.Link

	// IP address
	PeerPublicIPAddr  net.IP
	LocalPublicIPAddr net.IP

	// Traffic selector
	SelectedIPProtocol    uint8
	TrafficSelectorLocal  net.IPNet
	TrafficSelectorRemote net.IPNet

	// Security
	EncryptionAlgorithm               uint16
	InitiatorToResponderEncryptionKey []byte
	ResponderToInitiatorEncryptionKey []byte
	IntegrityAlgorithm                uint16
	InitiatorToResponderIntegrityKey  []byte
	ResponderToInitiatorIntegrityKey  []byte
	ESN                               bool

	// Encapsulate
	EnableEncapsulate bool
	TNGFPort          int
	NATPort           int

	// PDU Session IDs associated with this child SA
	PDUSessionIds []int64

	// UE context
	ThisUE *TNGFUe
}

type UDPSocketInfo struct {
	Conn     *net.UDPConn
	TNGFAddr *net.UDPAddr
	UEAddr   *net.UDPAddr
}

func (ue *TNGFUe) init(ranUeNgapId int64) {
	ue.RanUeNgapId = ranUeNgapId
	ue.AmfUeNgapId = AmfUeNgapIdUnspecified
	ue.PduSessionList = make(map[int64]*PDUSession)
	ue.TNGFChildSecurityAssociation = make(map[uint32]*ChildSecurityAssociation)
	ue.TemporaryExchangeMsgIDChildSAMapping = make(map[uint32]*ChildSecurityAssociation)
	ue.TemporaryExchangeMsgIDChildSAExpiresAt = make(map[uint32]time.Time)
	ue.TransactionChannels = make(map[uint32]chan bool)
}

func (ue *TNGFUe) Remove() {
	ue.NASMu.Lock()
	// remove from AMF context
	ue.DetachAMF()
	// remove from TNGF context
	tngfSelf := TNGFSelf()
	tngfSelf.DeleteTngfUe(ue.RanUeNgapId)
	ue.NASMu.Unlock()
	tngfSelf.DeleteIKESecurityAssociation(ue.TNGFIKESecurityAssociation.LocalSPI)
	tngfSelf.DeleteInternalUEIPAddr(ue.IPSecInnerIP.String())
	for _, pduSession := range ue.PduSessionList {
		tngfSelf.DeleteTEID(pduSession.GTPConnection.IncomingTEID)
	}
	// The pool is keyed by Calling Station ID. Only delete our own session: after a
	// reconnect the same key may already hold a newer session that must stay.
	if ue.RadiusSession != nil {
		tngfSelf.RadiusSessionPool.CompareAndDelete(ue.RadiusSession.CallingStationID, ue.RadiusSession)
	}
}

func (ue *TNGFUe) FindPDUSession(pduSessionID int64) *PDUSession {
	if pduSession, ok := ue.PduSessionList[pduSessionID]; ok {
		return pduSession
	} else {
		return nil
	}
}

func (ue *TNGFUe) CreatePDUSession(pduSessionID int64, snssai ie.SNSSAI) (*PDUSession, error) {
	if _, exists := ue.PduSessionList[pduSessionID]; exists {
		return nil, fmt.Errorf("PDU Session[ID:%d] is already exists", pduSessionID)
	}
	pduSession := &PDUSession{
		Id:       pduSessionID,
		Snssai:   snssai,
		QosFlows: make(map[int64]*QosFlow),
	}
	ue.PduSessionList[pduSessionID] = pduSession
	return pduSession, nil
}

// When TNGF send CREATE_CHILD_SA request to N3UE, the inbound SPI of childSA will be only stored first until
// receive response and call CompleteChildSAWithProposal to fill the all data of childSA
func (ue *TNGFUe) CreateHalfChildSA(msgID, inboundSPI uint32, pduSessionID int64) {
	ue.TemporaryExchangeMsgIDChildSAMu.Lock()
	defer ue.TemporaryExchangeMsgIDChildSAMu.Unlock()
	if ue.TemporaryExchangeMsgIDChildSAMapping == nil {
		ue.TemporaryExchangeMsgIDChildSAMapping = make(map[uint32]*ChildSecurityAssociation)
	}
	if ue.TemporaryExchangeMsgIDChildSAExpiresAt == nil {
		ue.TemporaryExchangeMsgIDChildSAExpiresAt = make(map[uint32]time.Time)
	}
	ue.cleanupExpiredHalfChildSA(time.Now())

	childSA := new(ChildSecurityAssociation)
	childSA.InboundSPI = inboundSPI
	childSA.PDUSessionIds = append(childSA.PDUSessionIds, pduSessionID)
	// Link UE context
	childSA.ThisUE = ue
	// Map Exchange Message ID and Child SA data until get paired response
	ue.TemporaryExchangeMsgIDChildSAMapping[msgID] = childSA
	ue.TemporaryExchangeMsgIDChildSAExpiresAt[msgID] = time.Now().Add(pendingChildSALifetime)
}

func (ue *TNGFUe) HasHalfChildSA(msgID uint32) bool {
	ue.TemporaryExchangeMsgIDChildSAMu.Lock()
	defer ue.TemporaryExchangeMsgIDChildSAMu.Unlock()
	ue.cleanupExpiredHalfChildSA(time.Now())

	_, ok := ue.TemporaryExchangeMsgIDChildSAMapping[msgID]
	return ok
}

func (ue *TNGFUe) cleanupExpiredHalfChildSA(now time.Time) {
	for msgID, expiresAt := range ue.TemporaryExchangeMsgIDChildSAExpiresAt {
		if now.After(expiresAt) {
			delete(ue.TemporaryExchangeMsgIDChildSAMapping, msgID)
			delete(ue.TemporaryExchangeMsgIDChildSAExpiresAt, msgID)
		}
	}
}

func (ue *TNGFUe) CompleteChildSA(msgID uint32, outboundSPI uint32,
	chosenSecurityAssociation *ike_message.SecurityAssociation,
) (*ChildSecurityAssociation, error) {
	ue.TemporaryExchangeMsgIDChildSAMu.Lock()
	defer ue.TemporaryExchangeMsgIDChildSAMu.Unlock()

	childSA, ok := ue.TemporaryExchangeMsgIDChildSAMapping[msgID]

	if !ok {
		return nil, fmt.Errorf("there's not a half child SA created by the exchange with message ID %d", msgID)
	}

	expiresAt, hasExpiry := ue.TemporaryExchangeMsgIDChildSAExpiresAt[msgID]
	if hasExpiry && time.Now().After(expiresAt) {
		delete(ue.TemporaryExchangeMsgIDChildSAMapping, msgID)
		delete(ue.TemporaryExchangeMsgIDChildSAExpiresAt, msgID)
		return nil, fmt.Errorf("half child SA for message ID %d expired", msgID)
	}

	// Remove mapping of exchange msg ID and child SA
	delete(ue.TemporaryExchangeMsgIDChildSAMapping, msgID)
	delete(ue.TemporaryExchangeMsgIDChildSAExpiresAt, msgID)

	if chosenSecurityAssociation == nil {
		return nil, errors.New("chosenSecurityAssociation is nil")
	}

	if len(chosenSecurityAssociation.Proposals) == 0 {
		return nil, errors.New("no proposal")
	}

	childSA.OutboundSPI = outboundSPI

	if len(chosenSecurityAssociation.Proposals[0].EncryptionAlgorithm) != 0 {
		childSA.EncryptionAlgorithm = chosenSecurityAssociation.Proposals[0].EncryptionAlgorithm[0].TransformID
	}
	if len(chosenSecurityAssociation.Proposals[0].IntegrityAlgorithm) != 0 {
		childSA.IntegrityAlgorithm = chosenSecurityAssociation.Proposals[0].IntegrityAlgorithm[0].TransformID
	}
	if len(chosenSecurityAssociation.Proposals[0].ExtendedSequenceNumbers) != 0 {
		if chosenSecurityAssociation.Proposals[0].ExtendedSequenceNumbers[0].TransformID == 0 {
			childSA.ESN = false
		} else {
			childSA.ESN = true
		}
	}

	// Record to UE context with inbound SPI as key
	ue.StoreChildSA(childSA.InboundSPI, childSA)
	// Record to TNGF context with inbound SPI as key
	tngfContext.ChildSA.Store(childSA.InboundSPI, childSA)

	return childSA, nil
}

func (ue *TNGFUe) StoreChildSA(inboundSPI uint32, childSA *ChildSecurityAssociation) {
	ue.ChildSAMu.Lock()
	defer ue.ChildSAMu.Unlock()
	ue.TNGFChildSecurityAssociation[inboundSPI] = childSA
}

func (ue *TNGFUe) DeleteChildSA(inboundSPI uint32) {
	ue.ChildSAMu.Lock()
	defer ue.ChildSAMu.Unlock()
	delete(ue.TNGFChildSecurityAssociation, inboundSPI)
}

func (ue *TNGFUe) RangeChildSA(fn func(uint32, *ChildSecurityAssociation)) {
	ue.ChildSAMu.RLock()
	defer ue.ChildSAMu.RUnlock()
	for spi, childSA := range ue.TNGFChildSecurityAssociation {
		fn(spi, childSA)
	}
}

func (ue *TNGFUe) AttachAMF(sctpAddr string) bool {
	if amf, ok := tngfContext.AMFPoolLoad(sctpAddr); ok {
		ueListMu.Lock()
		defer ueListMu.Unlock()
		amf.TngfUeList[ue.RanUeNgapId] = ue
		ue.AMF = amf
		return true
	} else {
		return false
	}
}

func (ue *TNGFUe) DetachAMF() {
	ueListMu.Lock()
	defer ueListMu.Unlock()
	if ue.AMF == nil || ue.AMF.TngfUeList[ue.RanUeNgapId] != ue {
		return
	}
	delete(ue.AMF.TngfUeList, ue.RanUeNgapId)
}

// MoveToAMF makes amf the serving AMF, replacing the AMF UE NGAP ID. It changes nothing and
// returns false if either AMF lists another UE under this RAN UE NGAP ID. The caller holds NASMu.
func (ue *TNGFUe) MoveToAMF(amf *TNGFAMF, amfUeNgapID int64) bool {
	ueListMu.Lock()
	defer ueListMu.Unlock()
	if ue.AMF == nil || amf == nil || amf.TngfUeList == nil {
		return false
	}
	// The RADIUS path sets ue.AMF without a list entry, so absent is fine.
	for _, a := range []*TNGFAMF{ue.AMF, amf} {
		if entry := a.TngfUeList[ue.RanUeNgapId]; entry != nil && entry != ue {
			return false
		}
	}
	delete(ue.AMF.TngfUeList, ue.RanUeNgapId)
	amf.TngfUeList[ue.RanUeNgapId] = ue
	ue.AMF, ue.AmfUeNgapId = amf, amfUeNgapID
	return true
}
