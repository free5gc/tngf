package handler

import (
	"encoding/binary"
	"errors"
	"net"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/sctp"
	gtp_service "github.com/free5gc/tngf/internal/gtp/service"
	"github.com/free5gc/tngf/internal/logger"
	ngap_message "github.com/free5gc/tngf/internal/ngap/message"
	"github.com/free5gc/tngf/pkg/context"
	ike_handler "github.com/free5gc/tngf/pkg/ike/handler"
	ike_message "github.com/free5gc/tngf/pkg/ike/message"
	"github.com/free5gc/tngf/pkg/radius/handler"
	radius_message "github.com/free5gc/tngf/pkg/radius/message"
	ngap_metrics "github.com/free5gc/util/metrics/ngap"
)

var ngapLog *logrus.Entry

func init() {
	ngapLog = logger.NgapLog
}

func HandleNGSetupResponse(sctpAddr string, conn *sctp.SCTPConn, message *ngapMessage.NGSetupResponse) {
	ngapLog.Infoln("[TNGF] Handle NG Setup Response")

	var iesCriticalityDiagnostics ie.CriticalityDiagnosticsIEList
	var cause *ie.Cause
	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.NG_SETUP_RESPONSE, &metricStatusOk, cause)

	if message == nil {
		ngapLog.Error("NGAP Message is nil")
		return
	}

	if message.AMFName == nil {
		ngapLog.Error("AMFName is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDAMFName,
				ie.TypeOfErrorPresentMissing))
	}
	if message.ServedGUAMIList == nil {
		ngapLog.Error("ServedGUAMIList is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDServedGUAMIList,
				ie.TypeOfErrorPresentMissing))
	}
	if message.RelativeAMFCapacity == nil {
		ngapLog.Error("RelativeAMFCapacity is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDRelativeAMFCapacity,
				ie.TypeOfErrorPresentMissing))
	}
	if message.PLMNSupportList == nil {
		ngapLog.Error("PLMNSupportList is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDPLMNSupportList,
				ie.TypeOfErrorPresentMissing))
	}

	if len(iesCriticalityDiagnostics.List) != 0 {
		ngapLog.Traceln("[NGAP] Sending error indication to AMF, because some mandatory IEs were not included")
		cause = buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentAbstractSyntaxErrorReject})
		procedureCode := ngapMessage.ProcedureCodeNGSetup
		triggeringMessage := aper.Enumerated(ngapMessage.MessageTypeSuccessfulOutcome)
		procedureCriticality := ie.CriticalityPresentReject
		criticalityDiagnostics := buildCriticalityDiagnostics(
			&procedureCode, &triggeringMessage, &procedureCriticality, &iesCriticalityDiagnostics)
		ngap_message.SendErrorIndicationWithSctpConn(conn, nil, nil, cause, &criticalityDiagnostics)
		return
	}

	amfInfo := context.TNGFSelf().NewTngfAmf(sctpAddr, conn)
	amfInfo.AMFName = message.AMFName
	amfInfo.ServedGUAMIList = message.ServedGUAMIList
	amfInfo.RelativeAMFCapacity = message.RelativeAMFCapacity
	amfInfo.PLMNSupportList = message.PLMNSupportList
	if message.CriticalityDiagnostics != nil {
		printCriticalityDiagnostics(message.CriticalityDiagnostics)
	}
	metricStatusOk = true
}

func HandleNGSetupFailure(sctpAddr string, conn *sctp.SCTPConn, message *ngapMessage.NGSetupFailure) {
	ngapLog.Infoln("[TNGF] Handle NG Setup Failure")

	// var cause *ngapType.Cause
	// var timeToWait *ngapType.TimeToWait
	// var criticalityDiagnostics *ngapType.CriticalityDiagnostics
	// var iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList

	// metricStatusOk := false
	// defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.NG_SETUP_FAILURE, &metricStatusOk, cause)

	// tngfSelf := context.TNGFSelf()

	// if message == nil {
	// 	ngapLog.Error("NGAP Message is nil")
	// 	return
	// }

	// unsuccessfulOutcome := message.UnsuccessfulOutcome
	// if unsuccessfulOutcome == nil {
	// 	ngapLog.Error("Unsuccessful Message is nil")
	// 	return
	// }

	// ngSetupFailure := unsuccessfulOutcome.Value.NGSetupFailure
	// if ngSetupFailure == nil {
	// 	ngapLog.Error("NGSetupFailure is nil")
	// 	return
	// }

	// for _, ie := range ngSetupFailure.ProtocolIEs.List {
	// 	switch ie.Id.Value {
	// 	case ngapType.ProtocolIEIDCause:
	// 		ngapLog.Traceln("[NGAP] Decode IE Cause")
	// 		cause = ie.Value.Cause
	// 		if cause == nil {
	// 			ngapLog.Error("Cause is nil")
	// 			item := buildCriticalityDiagnosticsIEItem(
	// 				ngapType.CriticalityPresentReject, ie.Id.Value, ngapType.TypeOfErrorPresentMissing)
	// 			iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	// 		}
	// 	case ngapType.ProtocolIEIDTimeToWait:
	// 		ngapLog.Traceln("[NGAP] Decode IE TimeToWait")
	// 		timeToWait = ie.Value.TimeToWait
	// 	case ngapType.ProtocolIEIDCriticalityDiagnostics:
	// 		ngapLog.Traceln("[NGAP] Decode IE CriticalityDiagnostics")
	// 		criticalityDiagnostics = ie.Value.CriticalityDiagnostics
	// 	}
	// }

	// if len(iesCriticalityDiagnostics.List) > 0 {
	// 	// TODO: Send error indication
	// 	ngapLog.Traceln("[NGAP] Sending error indication to AMF, because some mandatory IEs were not included")

	// 	cause = buildCause(ngapType.CausePresentProtocol, ngapType.CauseProtocolPresentAbstractSyntaxErrorReject)

	// 	procedureCode := ngapType.ProcedureCodeNGSetup
	// 	triggeringMessage := ngapType.TriggeringMessagePresentUnsuccessfullOutcome
	// 	procedureCriticality := ngapType.CriticalityPresentReject

	// 	criticalityDiagnostics := buildCriticalityDiagnostics(
	// 		&procedureCode, &triggeringMessage, &procedureCriticality, &iesCriticalityDiagnostics)

	// 	ngap_message.SendErrorIndicationWithSctpConn(conn, nil, nil, cause, &criticalityDiagnostics)

	// 	return
	// }

	// if cause != nil {
	// 	printAndGetCause(cause)
	// }

	// if criticalityDiagnostics != nil {
	// 	printCriticalityDiagnostics(criticalityDiagnostics)
	// }

	// var waitingTime int

	// if timeToWait != nil {
	// 	switch timeToWait.Value {
	// 	case ngapType.TimeToWaitPresentV1s:
	// 		waitingTime = 1
	// 	case ngapType.TimeToWaitPresentV2s:
	// 		waitingTime = 2
	// 	case ngapType.TimeToWaitPresentV5s:
	// 		waitingTime = 5
	// 	case ngapType.TimeToWaitPresentV10s:
	// 		waitingTime = 10
	// 	case ngapType.TimeToWaitPresentV20s:
	// 		waitingTime = 20
	// 	case ngapType.TimeToWaitPresentV60s:
	// 		waitingTime = 60
	// 	}
	// }

	// if waitingTime != 0 {
	// 	ngapLog.Infof("Wait at lease  %ds to reinitialize with same AMF[%s]", waitingTime, sctpAddr)
	// 	tngfSelf.AMFReInitAvailableListStore(sctpAddr, false)
	// 	time.AfterFunc(time.Duration(waitingTime)*time.Second, func() {
	// 		tngfSelf.AMFReInitAvailableListStore(sctpAddr, true)
	// 		ngap_message.SendNGSetupRequest(conn)
	// 	})
	// 	return
	// }
	//	metricStatusOk = true
}

func HandleNGReset(amf *context.TNGFAMF, message *ngapMessage.NGReset) {
	ngapLog.Infoln("[TNGF] Handle NG Reset")

	// var cause *ngapType.Cause
	// var resetType *ngapType.ResetType
	// var iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList

	// metricStatusOk := false
	// defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.NG_RESET, &metricStatusOk, cause)

	// tngfSelf := context.TNGFSelf()

	// if amf == nil {
	// 	ngapLog.Error("AMF Context is nil")
	// 	return
	// }

	// if message == nil {
	// 	ngapLog.Error("NGAP Message is nil")
	// 	return
	// }

	// initiatingMessage := message.InitiatingMessage
	// if initiatingMessage == nil {
	// 	ngapLog.Error("InitiatingMessage is nil")
	// 	return
	// }

	// nGReset := initiatingMessage.Value.NGReset
	// if nGReset == nil {
	// 	ngapLog.Error("nGReset is nil")
	// 	return
	// }

	// for _, ie := range nGReset.ProtocolIEs.List {
	// 	switch ie.Id.Value {
	// 	case ngapType.ProtocolIEIDCause:
	// 		ngapLog.Traceln("[NGAP] Decode IE Cause")
	// 		cause = ie.Value.Cause
	// 	case ngapType.ProtocolIEIDResetType:
	// 		ngapLog.Traceln("[NGAP] Decode IE ResetType")
	// 		resetType = ie.Value.ResetType
	// 		if resetType == nil {
	// 			ngapLog.Error("ResetType is nil")
	// 			item := buildCriticalityDiagnosticsIEItem(
	// 				ngapType.CriticalityPresentReject, ie.Id.Value, ngapType.TypeOfErrorPresentMissing)
	// 			iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	// 		}
	// 	}
	// }

	// if len(iesCriticalityDiagnostics.List) > 0 {
	// 	procudureCode := ngapType.ProcedureCodeNGReset
	// 	trigger := ngapType.TriggeringMessagePresentInitiatingMessage
	// 	criticality := ngapType.CriticalityPresentReject
	// 	criticalityDiagnostics := buildCriticalityDiagnostics(
	// 		&procudureCode, &trigger, &criticality, &iesCriticalityDiagnostics)
	// 	ngap_message.SendErrorIndication(amf, nil, nil, nil, &criticalityDiagnostics)
	// 	return
	// }

	// printAndGetCause(cause)

	// switch resetType.Present {
	// case ngapType.ResetTypePresentNGInterface:
	// 	ngapLog.Trace("ResetType Present: NG Interface")
	// 	// TODO: Release Uu Interface related to this amf(IPSec)
	// 	// Remove all Ue
	// 	amf.RemoveAllRelatedUe()
	// 	ngap_message.SendNGResetAcknowledge(amf, nil, nil)
	// case ngapType.ResetTypePresentPartOfNGInterface:
	// 	ngapLog.Trace("ResetType Present: Part of NG Interface")

	// 	partOfNGInterface := resetType.PartOfNGInterface
	// 	if partOfNGInterface == nil {
	// 		ngapLog.Error("PartOfNGInterface is nil")
	// 		return
	// 	}

	// 	var ue *context.TNGFUe

	// 	for _, ueAssociatedLogicalNGConnectionItem := range partOfNGInterface.List {
	// 		if ueAssociatedLogicalNGConnectionItem.RANUENGAPID != nil {
	// 			ngapLog.Tracef("RanUeNgapID[%d]", ueAssociatedLogicalNGConnectionItem.RANUENGAPID.Value)
	// 			ue, _ = tngfSelf.UePoolLoad(ueAssociatedLogicalNGConnectionItem.RANUENGAPID.Value)
	// 		} else if ueAssociatedLogicalNGConnectionItem.AMFUENGAPID != nil {
	// 			ngapLog.Tracef("AmfUeNgapID[%d]", ueAssociatedLogicalNGConnectionItem.AMFUENGAPID.Value)
	// 			ue = amf.FindUeByAmfUeNgapID(ueAssociatedLogicalNGConnectionItem.AMFUENGAPID.Value)
	// 		}

	// 		if ue == nil {
	// 			ngapLog.Warn("Cannot not find UE Context")
	// 			if ueAssociatedLogicalNGConnectionItem.AMFUENGAPID != nil {
	// 				ngapLog.Warnf("AmfUeNgapID[%d]", ueAssociatedLogicalNGConnectionItem.AMFUENGAPID.Value)
	// 			}
	// 			if ueAssociatedLogicalNGConnectionItem.RANUENGAPID != nil {
	// 				ngapLog.Warnf("RanUeNgapID[%d]", ueAssociatedLogicalNGConnectionItem.RANUENGAPID.Value)
	// 			}
	// 			continue
	// 		}
	// 		// TODO: Release Uu Interface (IPSec)
	// 		ue.Remove()
	// 	}
	// 	ngap_message.SendNGResetAcknowledge(amf, partOfNGInterface, nil)
	// default:
	// 	ngapLog.Warnf("Invalid ResetType[%d]", resetType.Present)
	// }

	// metricStatusOk = true
}

func HandleNGResetAcknowledge(amf *context.TNGFAMF, message *ngapMessage.NGResetAcknowledge) {
	ngapLog.Infoln("[TNGF] Handle NG Reset Acknowledge")

	// var uEAssociatedLogicalNGConnectionList *ngapType.UEAssociatedLogicalNGConnectionList
	// var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	// var syntaxCause *ngapType.Cause
	// metricStatusOk := false
	// defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.NG_RESET_ACKNOWLEDGE, &metricStatusOk, syntaxCause)

	// if amf == nil {
	// 	ngapLog.Error("AMF Context is nil")
	// 	return
	// }

	// if message == nil {
	// 	ngapLog.Error("NGAP Message is nil")
	// 	return
	// }

	// successfulOutcome := message.SuccessfulOutcome
	// if successfulOutcome == nil {
	// 	ngapLog.Error("SuccessfulOutcome is nil")
	// 	return
	// }

	// nGResetAcknowledge := successfulOutcome.Value.NGResetAcknowledge
	// if nGResetAcknowledge == nil {
	// 	ngapLog.Error("nGResetAcknowledge is nil")
	// 	return
	// }

	// for _, ie := range nGResetAcknowledge.ProtocolIEs.List {
	// 	switch ie.Id.Value {
	// 	case ngapType.ProtocolIEIDUEAssociatedLogicalNGConnectionList:
	// 		ngapLog.Traceln("[NGAP] Decode IE UEAssociatedLogicalNGConnectionList")
	// 		uEAssociatedLogicalNGConnectionList = ie.Value.UEAssociatedLogicalNGConnectionList
	// 	case ngapType.ProtocolIEIDCriticalityDiagnostics:
	// 		ngapLog.Traceln("[NGAP] Decode IE CriticalityDiagnostics")
	// 		criticalityDiagnostics = ie.Value.CriticalityDiagnostics
	// 	}
	// }

	// if uEAssociatedLogicalNGConnectionList != nil {
	// 	ngapLog.Tracef("%d UE association(s) has been reset", len(uEAssociatedLogicalNGConnectionList.List))
	// 	for i, item := range uEAssociatedLogicalNGConnectionList.List {
	// 		if item.AMFUENGAPID != nil && item.RANUENGAPID != nil {
	// 			ngapLog.Tracef("%d: AmfUeNgapID[%d] RanUeNgapID[%d]",
	// 				i+1, item.AMFUENGAPID.Value, item.RANUENGAPID.Value)
	// 		} else if item.AMFUENGAPID != nil {
	// 			ngapLog.Tracef("%d: AmfUeNgapID[%d] RanUeNgapID[unknown]", i+1, item.AMFUENGAPID.Value)
	// 		} else if item.RANUENGAPID != nil {
	// 			ngapLog.Tracef("%d: AmfUeNgapID[unknown] RanUeNgapID[%d]", i+1, item.RANUENGAPID.Value)
	// 		}
	// 	}
	// }

	// if criticalityDiagnostics != nil {
	// 	printCriticalityDiagnostics(criticalityDiagnostics)
	// }
	// metricStatusOk = true
}

func HandleInitialContextSetupRequest(amf *context.TNGFAMF, message *ngapMessage.InitialContextSetupRequest) {
	ngapLog.Infoln("[TNGF] Handle Initial Context Setup Request")

	var amfUeNgapID *ie.AMFUENGAPID
	var ranUeNgapID *ie.RANUENGAPID
	var oldAMF *ie.AMFName
	var ueAggregateMaximumBitRate *ie.UEAggregateMaximumBitRate
	var coreNetworkAssistanceInformation *ie.CoreNetworkAssistanceInformationForInactive
	var guami *ie.GUAMI
	var pduSessionResourceSetupListCxtReq *ie.PDUSessionResourceSetupListCxtReq
	var allowedNSSAI *ie.AllowedNSSAI
	var ueSecurityCapabilities *ie.UESecurityCapabilities
	var securityKey *ie.SecurityKey
	var traceActivation *ie.TraceActivation
	var ueRadioCapability *ie.UERadioCapability
	var indexToRFSP *ie.IndexToRFSP
	var maskedIMEISV *ie.MaskedIMEISV
	// var nasPDU *ngapType.NASPDU
	var emergencyFallbackIndicator *ie.EmergencyFallbackIndicator
	var iesCriticalityDiagnostics ie.CriticalityDiagnosticsIEList

	var cause *ie.Cause
	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	var tngfUe *context.TNGFUe
	tngfSelf := context.TNGFSelf()

	if message == nil {
		ngapLog.Error("NGAP Message is nil")
		return
	}

	amfUeNgapID = message.AMFUENGAPID
	ranUeNgapID = message.RANUENGAPID
	oldAMF = message.OldAMF
	ueAggregateMaximumBitRate = message.UEAggregateMaximumBitRate
	coreNetworkAssistanceInformation = message.CoreNetworkAssistanceInformationForInactive
	guami = message.GUAMI
	pduSessionResourceSetupListCxtReq = message.PDUSessionResourceSetupListCxtReq
	allowedNSSAI = message.AllowedNSSAI
	ueSecurityCapabilities = message.UESecurityCapabilities
	securityKey = message.SecurityKey
	traceActivation = message.TraceActivation
	ueRadioCapability = message.UERadioCapability
	indexToRFSP = message.IndexToRFSP
	maskedIMEISV = message.MaskedIMEISV
	// nasPDU = message.NASPDU
	emergencyFallbackIndicator = message.EmergencyFallbackIndicator

	if amfUeNgapID == nil {
		ngapLog.Error("AMFUENGAPID is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDAMFUENGAPID,
				ie.TypeOfErrorPresentMissing))
	}
	if ranUeNgapID == nil {
		ngapLog.Error("RANUENGAPID is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDRANUENGAPID,
				ie.TypeOfErrorPresentMissing))
	}
	if guami == nil {
		ngapLog.Error("GUAMI is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDGUAMI,
				ie.TypeOfErrorPresentMissing))
	}
	if allowedNSSAI == nil {
		ngapLog.Error("AllowedNSSAI is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDAllowedNSSAI,
				ie.TypeOfErrorPresentMissing))
	}
	if ueSecurityCapabilities == nil {
		ngapLog.Error("UESecurityCapabilities is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDUESecurityCapabilities,
				ie.TypeOfErrorPresentMissing))
	}
	if securityKey == nil {
		ngapLog.Error("SecurityKey is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDSecurityKey,
				ie.TypeOfErrorPresentMissing))
	}
	if coreNetworkAssistanceInformation != nil {
		ngapLog.Warnln("Not Supported IE [CoreNetworkAssistanceInformation]")
	}
	if traceActivation != nil {
		ngapLog.Warnln("Not Supported IE [TraceActivation]")
	}
	if emergencyFallbackIndicator != nil {
		ngapLog.Warnln("Not Supported IE [EmergencyFallbackIndicator]")
	}

	if len(iesCriticalityDiagnostics.List) > 0 {
		ngapLog.Traceln("[NGAP] Sending unsuccessful outcome to AMF, because some mandatory IEs were not included")
		cause = buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentAbstractSyntaxErrorFalselyConstructedMessage})

		criticalityDiagnostics := buildCriticalityDiagnostics(nil, nil, nil, &iesCriticalityDiagnostics)

		failedListCxtFail := new(ie.PDUSessionResourceFailedToSetupListCxtFail)
		if pduSessionResourceSetupListCxtReq != nil {
			for _, item := range pduSessionResourceSetupListCxtReq.List {
				if item.PDUSessionID == nil {
					continue
				}
				transfer, err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
				if err != nil {
					ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", err)
				}
				ngap_message.AppendPDUSessionResourceFailedToSetupListCxtfail(
					failedListCxtFail, item.PDUSessionID.Value, transfer)
			}
		}

		ngap_message.SendInitialContextSetupFailure(amf, tngfUe, *cause, failedListCxtFail, &criticalityDiagnostics)
		return
	}

	if (amfUeNgapID != nil) && (ranUeNgapID != nil) {
		// Find UE context
		var ok bool
		tngfUe, ok = tngfSelf.UePoolLoad(ranUeNgapID.Value)
		if !ok {
			ngapLog.Errorf("Unknown local UE NGAP ID. RanUENGAPID: %d", ranUeNgapID.Value)
			// TODO: build cause and handle error
			// Cause: Unknown local UE NGAP ID
			return
		} else if tngfUe.AmfUeNgapId != amfUeNgapID.Value {
			// TODO: build cause and handle error
			// Cause: Inconsistent remote UE NGAP ID
			return
		}
	}

	tngfUe.AmfUeNgapId = amfUeNgapID.Value
	tngfUe.RanUeNgapId = ranUeNgapID.Value

	if pduSessionResourceSetupListCxtReq != nil {
		if ueAggregateMaximumBitRate != nil {
			tngfUe.Ambr = ueAggregateMaximumBitRate
		} else {
			ngapLog.Errorln("IE[UEAggregateMaximumBitRate] is nil")
			cause = buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentAbstractSyntaxErrorFalselyConstructedMessage})

			criticalityDiagnosticsIEItem := buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject,
				ie.ProtocolIEIDUEAggregateMaximumBitRate, ie.TypeOfErrorPresentMissing)
			iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, criticalityDiagnosticsIEItem)
			criticalityDiagnostics := buildCriticalityDiagnostics(nil, nil, nil, &iesCriticalityDiagnostics)

			failedListCxtFail := new(ie.PDUSessionResourceFailedToSetupListCxtFail)
			for _, item := range pduSessionResourceSetupListCxtReq.List {
				if item.PDUSessionID == nil {
					continue
				}
				transfer, err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
				if err != nil {
					ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", err)
				}
				ngap_message.AppendPDUSessionResourceFailedToSetupListCxtfail(
					failedListCxtFail, item.PDUSessionID.Value, transfer)
			}

			ngap_message.SendInitialContextSetupFailure(amf, tngfUe, *cause, failedListCxtFail, &criticalityDiagnostics)
			return
		}

		setupListCxtRes := new(ie.PDUSessionResourceSetupListCxtRes)
		failedListCxtRes := new(ie.PDUSessionResourceFailedToSetupListCxtRes)
		// UE temporary data for PDU session setup response
		tngfUe.TemporaryPDUSessionSetupData = &context.PDUSessionSetupTemporaryData{
			SetupListCxtRes:  setupListCxtRes,
			FailedListCxtRes: failedListCxtRes,
		}
		tngfUe.TemporaryPDUSessionSetupData.NGAPProcedureCode.Value = ngapMessage.ProcedureCodeInitialContextSetup

		for _, item := range pduSessionResourceSetupListCxtReq.List {
			// TODO: send NAS to UE
			// pduSessionNasPdu := item.NASPDU
			if item.PDUSessionID == nil || item.SNSSAI == nil || item.PDUSessionResourceSetupRequestTransfer == nil {
				ngapLog.Errorf("PDU session setup item is missing a mandatory field")
				continue
			}
			pduSessionID := item.PDUSessionID.Value
			snssai := *item.SNSSAI

			transfer := ie.PDUSessionResourceSetupRequestTransfer{}
			err := transfer.Read(aper.NewPerBitData([]byte(*item.PDUSessionResourceSetupRequestTransfer)))
			if err != nil {
				ngapLog.Errorf("[PDUSessionID: %d] PDUSessionResourceSetupRequestTransfer Decode Error: %+v",
					pduSessionID, err)
				if failure := buildSetupTransferDecodeFailure(err); failure != nil {
					ngap_message.AppendPDUSessionResourceFailedToSetupListCxtRes(failedListCxtRes, pduSessionID, failure)
				}
				continue
			}

			pduSession, err := tngfUe.CreatePDUSession(pduSessionID, snssai)
			if err != nil {
				ngapLog.Errorf("Create PDU Session Error: %+v\n", err)

				cause = buildCause(&ie.CauseRadioNetwork{Value: ie.CauseRadioNetworkPresentMultiplePDUSessionIDInstances})
				unsuccessfulTransfer, buildErr := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
				if buildErr != nil {
					ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", buildErr)
				}
				ngap_message.AppendPDUSessionResourceFailedToSetupListCxtRes(
					failedListCxtRes, pduSessionID, unsuccessfulTransfer)
				continue
			}

			success, resTransfer := handlePDUSessionResourceSetupRequestTransfer(tngfUe, pduSession, transfer)
			if success {
				// Append this PDU session to unactivated PDU session list
				tngfUe.TemporaryPDUSessionSetupData.UnactivatedPDUSession = append(
					tngfUe.TemporaryPDUSessionSetupData.UnactivatedPDUSession, pduSessionID)
			} else {
				// Delete the pdusession store in UE conext
				delete(tngfUe.PduSessionList, pduSessionID)
				if resTransfer != nil {
					ngap_message.AppendPDUSessionResourceFailedToSetupListCxtRes(failedListCxtRes, pduSessionID, resTransfer)
				}
			}
		}
	}

	if oldAMF != nil {
		ngapLog.Debugf("Old AMF: %s\n", oldAMF.Value)
	}

	if guami != nil {
		tngfUe.Guami = guami
	}

	if allowedNSSAI != nil {
		tngfUe.AllowedNssai = allowedNSSAI
	}

	if maskedIMEISV != nil {
		tngfUe.MaskedIMEISV = maskedIMEISV
	}

	if ueRadioCapability != nil {
		tngfUe.RadioCapability = ueRadioCapability
	}

	if coreNetworkAssistanceInformation != nil {
		tngfUe.CoreNetworkAssistanceInformation = coreNetworkAssistanceInformation
	}

	if indexToRFSP != nil {
		tngfUe.IndexToRfsp = indexToRFSP.Value
	}

	if ueSecurityCapabilities != nil {
		tngfUe.SecurityCapabilities = ueSecurityCapabilities
	}

	if securityKey != nil {
		tngfUe.Ktngf = securityKey.Value.Bytes
	}

	// if nasPDU != nil {
	// TODO: Send NAS UE
	// }

	// Send EAP Success to UE
	responseRadiusMessage := new(radius_message.RadiusMessage)
	var responseRadiusPayload radius_message.RadiusPayloadContainer
	radiusSession := tngfUe.RadiusSession

	// Build RADIUS message
	responseRadiusMessage.BuildRadiusHeader(radius_message.AccessChallenge, radiusSession.PktId,
		radiusSession.Auth)
	responseRadiusMessage.Payloads.Reset()

	// EAP Success
	var identifier uint8
	identifier, err := handler.GenerateRandomUint8()
	if err != nil {
		ngapLog.Errorf("Generate random uint8 failed: %+v", err)
		return
	}
	responseRadiusPayload.BuildEAP5GNotification(identifier, tngfSelf.RadiusBindAddress)

	if radiusSession.Auth != nil {
		tmpRadiusMessage := *responseRadiusMessage
		payload := new(radius_message.RadiusPayload)
		payload.Type = radius_message.TypeMessageAuthenticator
		payload.Length = uint8(18)
		payload.Val = make([]byte, 16)

		tmpResponseRadiusPayload := responseRadiusPayload
		tmpResponseRadiusPayload = append(tmpResponseRadiusPayload, *payload)
		tmpRadiusMessage.Payloads = tmpResponseRadiusPayload

		payload.Val = handler.GetMessageAuthenticator(&tmpRadiusMessage)
		responseRadiusPayload = append(responseRadiusPayload, *payload)
	}

	tngfUe.RadiusSession.State = handler.InitialContextSetup
	responseRadiusMessage.Payloads = responseRadiusPayload

	// Send RADIUS message to UE
	handler.SendRadiusMessageToUE(tngfUe.RadiusConnection.Conn, tngfUe.RadiusConnection.TNGFAddr,
		tngfUe.RadiusConnection.UEAddr, responseRadiusMessage)

	metricStatusOk = true
}

func buildSetupTransferDecodeFailure(err error) []byte {
	var abstractSyntaxErr *ie.AbstractSyntaxErr
	if errors.As(err, &abstractSyntaxErr) {
		if cause, causeErr := abstractSyntaxErr.GetCause(); causeErr == nil && cause != nil {
			return buildSetupFailureTransfer(cause)
		}
		return buildSetupFailureTransfer(buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentUnspecified}))
	}
	return buildSetupFailureTransfer(buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentTransferSyntaxError}))
}

func buildSetupFailureTransfer(cause *ie.Cause) []byte {
	transfer, err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
	if err != nil {
		ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v", err)
		return nil
	}
	return transfer
}

func validateQosFlowSetupRequestList(list *ie.QosFlowSetupRequestList) error {
	if len(list.List) == 0 {
		return errors.New("QoS flow setup list is empty")
	}
	for _, item := range list.List {
		if item.QosFlowIdentifier == nil || item.QosFlowLevelQosParameters == nil {
			return errors.New("QoS flow setup item is missing a mandatory field")
		}
	}
	return nil
}

// handlePDUSessionResourceSetupRequestTransfer parse and store needed information from NGAP
// and setup user plane connection for UE
// Parameters:
// UE context :: a pointer to the UE's pdusession data structure ::
// SMF PDU session resource setup request transfer
// Return value:
// a status value indicate whether the handlling is "success" ::
// if failed, an unsuccessfulTransfer is set, otherwise, set to nil
func handlePDUSessionResourceSetupRequestTransfer(ue *context.TNGFUe, pduSession *context.PDUSession,
	transfer ie.PDUSessionResourceSetupRequestTransfer,
) (bool, []byte) {
	var pduSessionAMBR *ie.PDUSessionAggregateMaximumBitRate
	var ulNGUUPTNLInformation *ie.UPTransportLayerInformation
	var pduSessionType *ie.PDUSessionType
	var securityIndication *ie.SecurityIndication
	var networkInstance *ie.NetworkInstance
	var qosFlowSetupRequestList *ie.QosFlowSetupRequestList
	var iesCriticalityDiagnostics ie.CriticalityDiagnosticsIEList

	var cause *ie.Cause
	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	if transfer.ProtocolIEs != nil {
		for _, protocolIE := range transfer.ProtocolIEs.List {
			protocolIEID := protocolIE.Id()
			if protocolIEID == nil {
				continue
			}

			switch protocolIEID.Value {
			case ie.ProtocolIEIDPDUSessionAggregateMaximumBitRate:
				pduSessionAMBR = protocolIE.PDUSessionAggregateMaximumBitRate
			case ie.ProtocolIEIDULNGUUPTNLInformation:
				ulNGUUPTNLInformation = protocolIE.ULNGUUPTNLInformation
			case ie.ProtocolIEIDPDUSessionType:
				pduSessionType = protocolIE.PDUSessionType
			case ie.ProtocolIEIDSecurityIndication:
				securityIndication = protocolIE.SecurityIndication
			case ie.ProtocolIEIDNetworkInstance:
				networkInstance = protocolIE.NetworkInstance
			case ie.ProtocolIEIDQosFlowSetupRequestList:
				qosFlowSetupRequestList = protocolIE.QosFlowSetupRequestList
			}
		}
	}
	if ulNGUUPTNLInformation == nil {
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject,
				ie.ProtocolIEIDULNGUUPTNLInformation, ie.TypeOfErrorPresentMissing))
	}
	if pduSessionType == nil {
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject,
				ie.ProtocolIEIDPDUSessionType, ie.TypeOfErrorPresentMissing))
	}
	if qosFlowSetupRequestList == nil {
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject,
				ie.ProtocolIEIDQosFlowSetupRequestList, ie.TypeOfErrorPresentMissing))
	}

	if len(iesCriticalityDiagnostics.List) > 0 {
		cause = buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentAbstractSyntaxErrorFalselyConstructedMessage})
		criticalityDiagnostics := buildCriticalityDiagnostics(nil, nil, nil, &iesCriticalityDiagnostics)
		responseTransfer, err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(
			*cause, &criticalityDiagnostics)
		if err != nil {
			ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", err)
		}
		return false, responseTransfer
	}

	if err := validateQosFlowSetupRequestList(qosFlowSetupRequestList); err != nil {
		ngapLog.Errorf("[PDUSessionID: %d] %v", pduSession.Id, err)
		cause = buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentTransferSyntaxError})
		return false, buildSetupFailureTransfer(cause)
	}

	pduSession.Ambr = pduSessionAMBR
	pduSession.Type = pduSessionType
	pduSession.NetworkInstance = networkInstance

	// Security Indication
	if securityIndication != nil {
		if securityIndication.IntegrityProtectionIndication == nil ||
			securityIndication.ConfidentialityProtectionIndication == nil {
			cause = buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentSemanticError})
			responseTransfer, err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
			if err != nil {
				ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", err)
			}
			return false, responseTransfer
		}
		switch securityIndication.IntegrityProtectionIndication.Value {
		case ie.IntegrityProtectionIndicationPresentNotNeeded:
			pduSession.SecurityIntegrity = false
		case ie.IntegrityProtectionIndicationPresentPreferred:
			pduSession.SecurityIntegrity = true
		case ie.IntegrityProtectionIndicationPresentRequired:
			pduSession.SecurityIntegrity = true
		default:
			ngapLog.Error("Unknown security integrity indication")
			cause = buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentSemanticError})
			responseTransfer, err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
			if err != nil {
				ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", err)
			}
			return false, responseTransfer
		}

		switch securityIndication.ConfidentialityProtectionIndication.Value {
		case ie.ConfidentialityProtectionIndicationPresentNotNeeded:
			pduSession.SecurityCipher = false
		case ie.ConfidentialityProtectionIndicationPresentPreferred:
			pduSession.SecurityCipher = true
		case ie.ConfidentialityProtectionIndicationPresentRequired:
			pduSession.SecurityCipher = true
		default:
			ngapLog.Error("Unknown security confidentiality indication")
			cause = buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentSemanticError})
			responseTransfer, err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
			if err != nil {
				ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", err)
			}
			return false, responseTransfer
		}
	} else {
		pduSession.SecurityIntegrity = true
		pduSession.SecurityCipher = true
	}

	// TODO: apply qos rule
	for _, item := range qosFlowSetupRequestList.List {
		// QoS Flow
		qosFlow := new(context.QosFlow)
		qosFlow.Identifier = item.QosFlowIdentifier.Value
		qosFlow.Parameters = *item.QosFlowLevelQosParameters
		pduSession.QosFlows[item.QosFlowIdentifier.Value] = qosFlow
		// QFI List
		pduSession.QFIList = append(pduSession.QFIList, uint8(item.QosFlowIdentifier.Value))
	}

	// Setup GTP tunnel with UPF
	// TODO: Support IPv6
	gtpTunnel, ok := ulNGUUPTNLInformation.Choice.(*ie.GTPTunnel)
	if !ok || gtpTunnel == nil || gtpTunnel.TransportLayerAddress == nil || gtpTunnel.GTPTEID == nil {
		ngapLog.Error("UL NG-U UP TNL Information is not a complete GTP tunnel")
		cause = buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentAbstractSyntaxErrorReject})
		responseTransfer, err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
		if err != nil {
			ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", err)
		}
		return false, responseTransfer
	}
	upfIPv4 := ""
	if gtpTunnel.TransportLayerAddress.Value.BitLength == 32 {
		upfIPv4 = net.IP(gtpTunnel.TransportLayerAddress.Value.Bytes).String()
	}
	if upfIPv4 != "" {
		tngfSelf := context.TNGFSelf()

		gtpConnection := &context.GTPConnectionInfo{
			UPFIPAddr:    upfIPv4,
			OutgoingTEID: binary.BigEndian.Uint32(gtpTunnel.GTPTEID.Value),
		}

		if userPlaneConnection, found := tngfSelf.GTPConnectionWithUPFLoad(upfIPv4); found {
			// UPF UDP address
			upfUDPAddr, err := net.ResolveUDPAddr("udp", upfIPv4+":2152")
			if err != nil {
				ngapLog.Errorf("Resolve UDP address failed: %+v", err)
				cause = buildCause(&ie.CauseTransport{Value: ie.CauseTransportPresentTransportResourceUnavailable})
				responseTransfer, pdu_err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
				if pdu_err != nil {
					ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", pdu_err)
				}
				return false, responseTransfer
			}

			// UE TEID
			ueTEID := tngfSelf.NewTEID(ue)
			if ueTEID == 0 {
				ngapLog.Error("Invalid TEID (0).")
				cause = buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentUnspecified})
				responseTransfer, pdu_err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
				if pdu_err != nil {
					ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", pdu_err)
				}
				return false, responseTransfer
			}

			// Set UE associated GTP connection
			gtpConnection.UPFUDPAddr = upfUDPAddr
			gtpConnection.IncomingTEID = ueTEID
			gtpConnection.UserPlaneConnection = userPlaneConnection
		} else {
			// Setup GTP connection with UPF
			gtp_userPlaneConnection, upfUDPAddr, gtp_err := gtp_service.SetupGTPTunnelWithUPF(upfIPv4)
			if gtp_err != nil {
				ngapLog.Errorf("Setup GTP connection with UPF failed: %+v", gtp_err)
				cause = buildCause(&ie.CauseTransport{Value: ie.CauseTransportPresentTransportResourceUnavailable})
				responseTransfer, err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
				if err != nil {
					ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", err)
				}
				return false, responseTransfer
			}

			// UE TEID
			ueTEID := tngfSelf.NewTEID(ue)
			if ueTEID == 0 {
				ngapLog.Error("Invalid TEID (0).")
				cause = buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentUnspecified})
				responseTransfer, pdu_err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
				if pdu_err != nil {
					ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", pdu_err)
				}
				return false, responseTransfer
			}

			// Setup GTP connection with UPF
			gtpConnection.UPFUDPAddr = upfUDPAddr
			gtpConnection.IncomingTEID = ueTEID
			gtpConnection.UserPlaneConnection = gtp_userPlaneConnection

			// Store GTP connection with UPF into TNGF context
			tngfSelf.GTPConnectionWithUPFStore(upfIPv4, gtp_userPlaneConnection)
		}

		pduSession.GTPConnection = gtpConnection
	} else {
		ngapLog.Error("Cannot parse \"PDU session resource setup request transfer\" message \"UL NG-U UP TNL Information\"")
		cause = buildCause(&ie.CauseProtocol{Value: ie.CauseProtocolPresentAbstractSyntaxErrorReject})
		responseTransfer, err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
		if err != nil {
			ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", err)
		}
		return false, responseTransfer
	}

	metricStatusOk = true
	return true, nil
}

func HandleUEContextModificationRequest(amf *context.TNGFAMF, message *ngapMessage.UEContextModificationRequest) {
	ngapLog.Infoln("[TNGF] Handle UE Context Modification Request")

	// if amf == nil {
	// 	ngapLog.Error("Corresponding AMF context not found")
	// 	return
	// }

	// var amfUeNgapID *ngapType.AMFUENGAPID
	// var newAmfUeNgapID *ngapType.AMFUENGAPID
	// var ranUeNgapID *ngapType.RANUENGAPID
	// var ueAggregateMaximumBitRate *ngapType.UEAggregateMaximumBitRate
	// var ueSecurityCapabilities *ngapType.UESecurityCapabilities
	// var securityKey *ngapType.SecurityKey
	// var indexToRFSP *ngapType.IndexToRFSP
	// var iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList

	var cause *ie.Cause
	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	// var tngfUe *context.TNGFUe
	// tngfSelf := context.TNGFSelf()

	// if message == nil {
	// 	ngapLog.Error("NGAP Message is nil")
	// 	return
	// }

	// initiatingMessage := message.InitiatingMessage
	// if initiatingMessage == nil {
	// 	ngapLog.Error("Initiating Message is nil")
	// 	return
	// }

	// ueContextModificationRequest := initiatingMessage.Value.UEContextModificationRequest
	// if ueContextModificationRequest == nil {
	// 	ngapLog.Error("UEContextModificationRequest is nil")
	// 	return
	// }

	// for _, ie := range ueContextModificationRequest.ProtocolIEs.List {
	// 	switch ie.Id.Value {
	// 	case ngapType.ProtocolIEIDAMFUENGAPID:
	// 		ngapLog.Traceln("[NGAP] Decode IE AMFUENGAPID")
	// 		amfUeNgapID = ie.Value.AMFUENGAPID
	// 		if amfUeNgapID == nil {
	// 			ngapLog.Errorf("AMFUENGAPID is nil")
	// 			item := buildCriticalityDiagnosticsIEItem(
	// 				ngapType.CriticalityPresentReject, ie.Id.Value, ngapType.TypeOfErrorPresentMissing)
	// 			iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	// 		}
	// 	case ngapType.ProtocolIEIDRANUENGAPID:
	// 		ngapLog.Traceln("[NGAP] Decode IE RANUENGAPID")
	// 		ranUeNgapID = ie.Value.RANUENGAPID
	// 		if ranUeNgapID == nil {
	// 			ngapLog.Errorf("RANUENGAPID is nil")
	// 			item := buildCriticalityDiagnosticsIEItem(
	// 				ngapType.CriticalityPresentReject, ie.Id.Value, ngapType.TypeOfErrorPresentMissing)
	// 			iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	// 		}
	// 	case ngapType.ProtocolIEIDSecurityKey:
	// 		ngapLog.Traceln("[NGAP] Decode IE SecurityKey")
	// 		securityKey = ie.Value.SecurityKey
	// 	case ngapType.ProtocolIEIDIndexToRFSP:
	// 		ngapLog.Traceln("[NGAP] Decode IE IndexToRFSP")
	// 		indexToRFSP = ie.Value.IndexToRFSP
	// 	case ngapType.ProtocolIEIDUEAggregateMaximumBitRate:
	// 		ngapLog.Traceln("[NGAP] Decode IE UEAggregateMaximumBitRate")
	// 		ueAggregateMaximumBitRate = ie.Value.UEAggregateMaximumBitRate
	// 	case ngapType.ProtocolIEIDUESecurityCapabilities:
	// 		ngapLog.Traceln("[NGAP] Decode IE UESecurityCapabilities")
	// 		ueSecurityCapabilities = ie.Value.UESecurityCapabilities
	// 	case ngapType.ProtocolIEIDCoreNetworkAssistanceInformation:
	// 		ngapLog.Traceln("[NGAP] Decode IE CoreNetworkAssistanceInformation")
	// 		ngapLog.Warnln("Not Supported IE [CoreNetworkAssistanceInformation]")
	// 	case ngapType.ProtocolIEIDEmergencyFallbackIndicator:
	// 		ngapLog.Traceln("[NGAP] Decode IE EmergencyFallbackIndicator")
	// 		ngapLog.Warnln("Not Supported IE [EmergencyFallbackIndicator]")
	// 	case ngapType.ProtocolIEIDNewAMFUENGAPID:
	// 		ngapLog.Traceln("[NGAP] Decode IE NewAMFUENGAPID")
	// 		newAmfUeNgapID = ie.Value.NewAMFUENGAPID
	// 	}
	// }

	// if len(iesCriticalityDiagnostics.List) > 0 {
	// 	// TODO: send unsuccessful outcome or error indication
	// 	return
	// }

	// if (amfUeNgapID != nil) && (ranUeNgapID != nil) {
	// 	// Find UE context
	// 	var ok bool
	// 	tngfUe, ok = tngfSelf.UePoolLoad(ranUeNgapID.Value)
	// 	if !ok {
	// 		ngapLog.Errorf("Unknown local UE NGAP ID. RanUENGAPID: %d", ranUeNgapID.Value)
	// 		// TODO: build cause and handle error
	// 		// Cause: Unknown local UE NGAP ID
	// 		return
	// 	} else {
	// 		if tngfUe.AmfUeNgapId != amfUeNgapID.Value {
	// 			// TODO: build cause and handle error
	// 			// Cause: Inconsistent remote UE NGAP ID
	// 			return
	// 		}
	// 	}
	// }

	// if newAmfUeNgapID != nil {
	// 	ngapLog.Debugf("New AmfUeNgapID[%d]\n", newAmfUeNgapID.Value)
	// 	tngfUe.AmfUeNgapId = newAmfUeNgapID.Value
	// }

	// if ueAggregateMaximumBitRate != nil {
	// 	tngfUe.Ambr = ueAggregateMaximumBitRate
	// 	// TODO: use the received UE Aggregate Maximum Bit Rate for all non-GBR QoS flows
	// }

	// if ueSecurityCapabilities != nil {
	// 	tngfUe.SecurityCapabilities = ueSecurityCapabilities
	// }

	// if securityKey != nil {
	// 	tngfUe.Ktngf = securityKey.Value.Bytes
	// }

	// // TODO: use new security key to update security context

	// if indexToRFSP != nil {
	// 	tngfUe.IndexToRfsp = indexToRFSP.Value
	// }

	// ngap_message.SendUEContextModificationResponse(amf, tngfUe, nil)
	// metricStatusOk = true
}

func HandleUEContextReleaseCommand(amf *context.TNGFAMF, message *ngapMessage.UEContextReleaseCommand) {
	ngapLog.Infoln("[TNGF] Handle UE Context Release Command")

	if amf == nil {
		ngapLog.Error("Corresponding AMF context not found")
		return
	}

	var cause *ie.Cause
	var iesCriticalityDiagnostics ie.CriticalityDiagnosticsIEList

	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.UE_CONTEXT_RELEASE_COMMAND, &metricStatusOk, cause)

	var tngfUe *context.TNGFUe
	tngfSelf := context.TNGFSelf()

	if message == nil {
		ngapLog.Error("NGAP Message is nil")
		return
	}

	if message.UENGAPIDs == nil {
		ngapLog.Errorf("UENGAPIDs is nil")
		item := buildCriticalityDiagnosticsIEItem(
			ie.CriticalityPresentReject,
			ie.ProtocolIEIDUENGAPIDs,
			ie.TypeOfErrorPresentMissing,
		)
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	}
	if message.Cause == nil {
		ngapLog.Errorf("Cause is nil")
		item := buildCriticalityDiagnosticsIEItem(
			ie.CriticalityPresentIgnore,
			ie.ProtocolIEIDCause,
			ie.TypeOfErrorPresentMissing,
		)
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	} else {
		cause = message.Cause
	}

	if len(iesCriticalityDiagnostics.List) > 0 {
		procudureCode := ngapMessage.ProcedureCodeUEContextRelease
		trigger := aper.Enumerated(ngapMessage.MessageTypeInitiatingMessage)
		criticality := ie.CriticalityPresentReject
		criticalityDiagnostics := buildCriticalityDiagnostics(
			&procudureCode, &trigger, &criticality, &iesCriticalityDiagnostics)
		ngap_message.SendErrorIndication(amf, nil, nil, nil, &criticalityDiagnostics)
		return
	}

	switch ueNgapIDs := message.UENGAPIDs.Choice.(type) {
	case *ie.UENGAPIDPair:
		var ok bool
		if ueNgapIDs.RANUENGAPID != nil {
			tngfUe, ok = tngfSelf.UePoolLoad(ueNgapIDs.RANUENGAPID.Value)
		}
		if !ok {
			if ueNgapIDs.AMFUENGAPID == nil {
				ngapLog.Error("AMFUENGAPID is nil in UENGAPIDPair")
				return
			}
			tngfUe = amf.FindUeByAmfUeNgapID(ueNgapIDs.AMFUENGAPID.Value)
		}
	case *ie.AMFUENGAPID:
		// TODO: find UE according to specific AMF
		// The implementation here may have error when TNGF need to
		// connect multiple AMFs.
		// Use UEpool in AMF context can solve this problem
		tngfUe = amf.FindUeByAmfUeNgapID(ueNgapIDs.Value)
	default:
		ngapLog.Warn("Unsupported UENGAPIDs choice in UE Context Release Command")
		return
	}

	if tngfUe == nil {
		// TODO: send error indication(unknown local ngap ue id)
		ngapLog.Error("TngfUE is nil")
		return
	}

	if cause != nil {
		printAndGetCause(cause)
	}

	// Send IKE DELETE request and wait briefly for the peer response before reporting NGAP release complete.
	messageID := ike_handler.SendIKESADeletion(tngfUe.TNGFIKESecurityAssociation)
	if messageID == 0 {
		ngapLog.Errorf("Failed to send IKE SA Deletion, MessageID is 0. Releasing context directly.")
		ngap_message.SendUEContextReleaseComplete(amf, tngfUe, nil)
		if err := releaseTngfUeAndIkeSa(tngfUe); err != nil {
			ngapLog.Errorf("Error while releasing UE resources on fallback: %+v", err)
		}
		metricStatusOk = true
		return
	}

	doneChan := make(chan bool, 1)
	if tngfUe.TransactionChannels == nil {
		tngfUe.TransactionChannels = make(map[uint32]chan bool)
	}
	tngfUe.TransactionChannels[messageID] = doneChan
	ngapLog.Infof("Waiting for IKE response for transaction [MessageID: %d]...", messageID)

	select {
	case <-doneChan:
		ngapLog.Infof("IKE response received for transaction [MessageID: %d]. Proceeding with NGAP release.", messageID)
	case <-time.After(5 * time.Second):
		ngapLog.Warnf("Timed out waiting for IKE response for transaction [MessageID: %d]", messageID)
		delete(tngfUe.TransactionChannels, messageID)
	}

	ngap_message.SendUEContextReleaseComplete(amf, tngfUe, nil)

	if err := releaseTngfUeAndIkeSa(tngfUe); err != nil {
		ngapLog.Errorf("Error while releasing UE resources: %+v", err)
		return
	}

	metricStatusOk = true
}

func releaseTngfUeAndIkeSa(ue *context.TNGFUe) error {
	ngapLog.Infof("Releasing all resources for UE")

	if ue == nil {
		return errors.New("TNGFUe is nil")
	}

	ue.Remove()

	ngapLog.Infof("Successfully released TNGF UE context for AMF_UE_NGAP_ID: %d", ue.AmfUeNgapId)
	return nil
}

func encapNasMsgToEnvelope(nasPDU *ie.NASPDU) []byte {
	// According to TS 24.502 8.2.4,
	// in order to transport a NAS message over the non-3GPP access between the UE and the TNGF,
	// the NAS message shall be framed in a NAS message envelope as defined in subclause 9.4.
	// According to TS 24.502 9.4,
	// a NAS message envelope = Length | NAS Message
	nasEnv := make([]byte, 2)
	binary.BigEndian.PutUint16(nasEnv, uint16(len(nasPDU.Value)))
	nasEnv = append(nasEnv, nasPDU.Value...)
	return nasEnv
}

func HandleDownlinkNASTransport(amf *context.TNGFAMF, message *ngapMessage.DownlinkNASTransport) {
	ngapLog.Infoln("[TNGF] Handle Downlink NAS Transport")

	if amf == nil {
		ngapLog.Error("Corresponding AMF context not found")
		return
	}

	var amfUeNgapID *ie.AMFUENGAPID
	var ranUeNgapID *ie.RANUENGAPID
	var oldAMF *ie.AMFName
	var nasPDU *ie.NASPDU
	var indexToRFSP *ie.IndexToRFSP
	var ueAggregateMaximumBitRate *ie.UEAggregateMaximumBitRate
	var allowedNSSAI *ie.AllowedNSSAI
	var iesCriticalityDiagnostics ie.CriticalityDiagnosticsIEList

	var cause *ie.Cause
	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	var tngfUe *context.TNGFUe

	tngfSelf := context.TNGFSelf()

	if message == nil {
		ngapLog.Error("NGAP Message is nil")
		return
	}

	amfUeNgapID = message.AMFUENGAPID
	ranUeNgapID = message.RANUENGAPID
	oldAMF = message.OldAMF
	nasPDU = message.NASPDU
	indexToRFSP = message.IndexToRFSP
	ueAggregateMaximumBitRate = message.UEAggregateMaximumBitRate
	allowedNSSAI = message.AllowedNSSAI
	if amfUeNgapID == nil {
		ngapLog.Error("AMFUENGAPID is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDAMFUENGAPID,
				ie.TypeOfErrorPresentMissing))
	}
	if ranUeNgapID == nil {
		ngapLog.Error("RANUENGAPID is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDRANUENGAPID,
				ie.TypeOfErrorPresentMissing))
	}
	if nasPDU == nil {
		ngapLog.Error("NASPDU is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDNASPDU,
				ie.TypeOfErrorPresentMissing))
	}
	if len(iesCriticalityDiagnostics.List) != 0 {
		ngapLog.Error("Downlink NAS Transport is missing a mandatory IE")
		return
	}

	if ranUeNgapID != nil {
		var ok bool
		tngfUe, ok = tngfSelf.UePoolLoad(ranUeNgapID.Value)
		if !ok {
			ngapLog.Warnf("No UE Context[RanUeNgapID:%d]\n", ranUeNgapID.Value)
			return
		}
	}

	if amfUeNgapID != nil {
		if tngfUe.AmfUeNgapId == context.AmfUeNgapIdUnspecified {
			ngapLog.Tracef("Create new logical UE-associated NG-connection")
			tngfUe.AmfUeNgapId = amfUeNgapID.Value
		} else if tngfUe.AmfUeNgapId != amfUeNgapID.Value {
			ngapLog.Warn("AMFUENGAPID unmatched")
			return
		}
	}

	if oldAMF != nil {
		ngapLog.Debugf("Old AMF: %s\n", oldAMF.Value)
	}

	if indexToRFSP != nil {
		tngfUe.IndexToRfsp = indexToRFSP.Value
	}

	if ueAggregateMaximumBitRate != nil {
		tngfUe.Ambr = ueAggregateMaximumBitRate
	}

	if allowedNSSAI != nil {
		tngfUe.AllowedNssai = allowedNSSAI
	}

	if nasPDU != nil {
		// Send NAS via RADIUS EAP
		if !tngfUe.SignallingIPsecSAEstablished {
			responseRadiusMessage := new(radius_message.RadiusMessage)
			var responseRadiusPayload radius_message.RadiusPayloadContainer
			radiusSession := tngfUe.RadiusSession

			// Build RADIUS message
			responseRadiusMessage.BuildRadiusHeader(radius_message.AccessChallenge, radiusSession.PktId,
				radiusSession.Auth)

			// EAP-5G
			identifier, err := handler.GenerateRandomUint8()
			if err != nil {
				ngapLog.Errorf("Generate random uint8 failed: %+v", err)
				return
			}

			responseRadiusPayload.BuildEAP5GNAS(identifier, nasPDU.Value)

			if radiusSession.Auth != nil {
				tmpRadiusMessage := *responseRadiusMessage
				payload := new(radius_message.RadiusPayload)
				payload.Type = radius_message.TypeMessageAuthenticator
				payload.Length = uint8(18)
				payload.Val = make([]byte, 16)

				tmpResponseRadiusPayload := responseRadiusPayload
				tmpResponseRadiusPayload = append(tmpResponseRadiusPayload, *payload)
				tmpRadiusMessage.Payloads = tmpResponseRadiusPayload

				payload.Val = handler.GetMessageAuthenticator(&tmpRadiusMessage)
				responseRadiusPayload = append(responseRadiusPayload, *payload)
			}

			responseRadiusMessage.Payloads = responseRadiusPayload
			handler.SendRadiusMessageToUE(tngfUe.RadiusConnection.Conn, tngfUe.RadiusConnection.TNGFAddr,
				tngfUe.RadiusConnection.UEAddr, responseRadiusMessage)
		} else {
			// Using a "NAS message envelope" to transport a NAS message
			nasEnv := encapNasMsgToEnvelope(nasPDU)
			if tngfUe.TCPConnection != nil {
				// TCP connection already established – write directly so the UE
				// can receive the message (e.g. Deregistration Accept) right away.
				if n, err := tngfUe.TCPConnection.Write(nasEnv); err != nil {
					ngapLog.Errorf("Send NAS to UE via TCP failed: %+v", err)
				} else {
					ngapLog.Tracef("Forwarded downlink NAS to UE via TCP. Wrote %d bytes", n)
				}
			} else {
				// TCP connection not yet established – cache the message and
				// deliver it once the connection comes up.
				tngfUe.TemporaryCachedNASMessage = nasEnv
			}
		}
	}
	metricStatusOk = true
}

func HandlePDUSessionResourceSetupRequest(amf *context.TNGFAMF, message *ngapMessage.PDUSessionResourceSetupRequest) {
	ngapLog.Infoln("[TNGF] Handle PDU Session Resource Setup Request")

	if amf == nil {
		ngapLog.Error("Corresponding AMF context not found")
		return
	}

	var amfUeNgapID *ie.AMFUENGAPID
	var ranUeNgapID *ie.RANUENGAPID
	var nasPDU *ie.NASPDU
	var pduSessionResourceSetupListSUReq *ie.PDUSessionResourceSetupListSUReq
	var iesCriticalityDiagnostics ie.CriticalityDiagnosticsIEList
	var pduSessionEstablishmentAccept *ie.NASPDU

	var cause *ie.Cause
	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	var tngfUe *context.TNGFUe

	tngfSelf := context.TNGFSelf()

	if message == nil {
		ngapLog.Error("NGAP Message is nil")
		return
	}

	amfUeNgapID = message.AMFUENGAPID
	ranUeNgapID = message.RANUENGAPID
	nasPDU = message.NASPDU
	pduSessionResourceSetupListSUReq = message.PDUSessionResourceSetupListSUReq
	if amfUeNgapID != nil {
		tngfUe = amf.FindUeByAmfUeNgapID(amfUeNgapID.Value)
	}
	if amfUeNgapID == nil {
		ngapLog.Error("AMFUENGAPID is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDAMFUENGAPID,
				ie.TypeOfErrorPresentMissing))
	}
	if ranUeNgapID == nil {
		ngapLog.Error("RANUENGAPID is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject, ie.ProtocolIEIDRANUENGAPID,
				ie.TypeOfErrorPresentMissing))
	}
	if pduSessionResourceSetupListSUReq == nil {
		ngapLog.Error("PDUSessionResourceSetupListSUReq is nil")
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List,
			buildCriticalityDiagnosticsIEItem(ie.CriticalityPresentReject,
				ie.ProtocolIEIDPDUSessionResourceSetupListSUReq, ie.TypeOfErrorPresentMissing))
	}

	if len(iesCriticalityDiagnostics.List) > 0 {
		// TODO: Send error indication to AMF
		ngapLog.Errorln("Sending error indication to AMF")
		return
	}

	if (amfUeNgapID != nil) && (ranUeNgapID != nil) {
		// Find UE context
		var ok bool
		tngfUe, ok = tngfSelf.UePoolLoad(ranUeNgapID.Value)
		if !ok {
			ngapLog.Errorf("Unknown local UE NGAP ID. RanUENGAPID: %d", ranUeNgapID.Value)
			// TODO: build cause and handle error
			// Cause: Unknown local UE NGAP ID
			return
		} else if tngfUe.AmfUeNgapId != amfUeNgapID.Value {
			// TODO: build cause and handle error
			// Cause: Inconsistent remote UE NGAP ID
			return
		}
	}

	if nasPDU != nil {
		// TODO: Send NAS to UE
		if tngfUe.TCPConnection == nil {
			ngapLog.Error("No IPSec NAS signaling SA for this UE")
			return
		} else {
			// Using a "NAS message envelope" to transport a NAS message
			// over the non-3GPP access between the UE and the TNGF
			nasEnv := encapNasMsgToEnvelope(nasPDU)

			if n, err := tngfUe.TCPConnection.Write(nasEnv); err != nil {
				ngapLog.Errorf("Send NAS to UE failed: %+v", err)
				return
			} else {
				ngapLog.Tracef("Wrote %d bytes", n)
			}
		}
	}

	if pduSessionResourceSetupListSUReq != nil {
		setupListSURes := new(ie.PDUSessionResourceSetupListSURes)
		failedListSURes := new(ie.PDUSessionResourceFailedToSetupListSURes)
		// UE temporary data for PDU session setup response
		tngfUe.TemporaryPDUSessionSetupData = &context.PDUSessionSetupTemporaryData{
			SetupListSURes:  setupListSURes,
			FailedListSURes: failedListSURes,
		}
		tngfUe.TemporaryPDUSessionSetupData.NGAPProcedureCode.Value = ngapMessage.ProcedureCodePDUSessionResourceSetup

		for _, item := range pduSessionResourceSetupListSUReq.List {
			if item.PDUSessionID == nil || item.SNSSAI == nil || item.PDUSessionResourceSetupRequestTransfer == nil {
				ngapLog.Errorf("PDU session setup item is missing a mandatory field")
				continue
			}
			pduSessionID := item.PDUSessionID.Value
			snssai := item.SNSSAI
			transfer := ie.PDUSessionResourceSetupRequestTransfer{}
			err := transfer.Read(aper.NewPerBitData([]byte(*item.PDUSessionResourceSetupRequestTransfer)))
			if err != nil {
				ngapLog.Errorf("[PDUSessionID: %d] PDUSessionResourceSetupRequestTransfer Decode Error: %+v",
					pduSessionID, err)
				if failure := buildSetupTransferDecodeFailure(err); failure != nil {
					ngap_message.AppendPDUSessionResourceFailedToSetupListSURes(failedListSURes, pduSessionID, failure)
				}
				continue
			}

			pduSession, err := tngfUe.CreatePDUSession(pduSessionID, *snssai)
			if err != nil {
				ngapLog.Errorf("Create PDU Session Error: %+v\n", err)

				cause = buildCause(&ie.CauseRadioNetwork{Value: ie.CauseRadioNetworkPresentMultiplePDUSessionIDInstances})
				unsuccessfulTransfer, buildErr := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
				if buildErr != nil {
					ngapLog.Errorf("Build PDUSessionResourceSetupUnsuccessfulTransfer Error: %+v\n", buildErr)
				}
				ngap_message.AppendPDUSessionResourceFailedToSetupListSURes(failedListSURes, pduSessionID, unsuccessfulTransfer)
				continue
			}

			success, resTransfer := handlePDUSessionResourceSetupRequestTransfer(tngfUe, pduSession, transfer)
			if success {
				pduSessionEstablishmentAccept = item.PDUSessionNASPDU
				// Append this PDU session to unactivated PDU session list
				tngfUe.TemporaryPDUSessionSetupData.UnactivatedPDUSession = append(
					tngfUe.TemporaryPDUSessionSetupData.UnactivatedPDUSession, pduSessionID)
			} else {
				// Delete the pdusession store in UE conext
				delete(tngfUe.PduSessionList, pduSessionID)
				if resTransfer != nil {
					ngap_message.AppendPDUSessionResourceFailedToSetupListSURes(failedListSURes, pduSessionID, resTransfer)
				}
			}
		}
	}

	if tngfUe.TemporaryPDUSessionSetupData != nil {
		for {
			if len(tngfUe.TemporaryPDUSessionSetupData.UnactivatedPDUSession) != 0 {
				pduSessionID := tngfUe.TemporaryPDUSessionSetupData.UnactivatedPDUSession[0]
				pduSession := tngfUe.PduSessionList[pduSessionID]

				ikeSecurityAssociation := tngfUe.TNGFIKESecurityAssociation
				// Send CREATE_CHILD_SA to UE
				ikeMessage := new(ike_message.IKEMessage)
				var ikePayload ike_message.IKEPayloadContainer

				// Build IKE message
				ikeMessage.BuildIKEHeader(ikeSecurityAssociation.RemoteSPI,
					ikeSecurityAssociation.LocalSPI, ike_message.CREATE_CHILD_SA,
					0, ikeSecurityAssociation.ResponderMessageID)
				ikeMessage.Payloads.Reset()
				// Add MessageID for IKE security association
				ikeSecurityAssociation.ResponderMessageID++

				// Build SA
				requestSA := ikePayload.BuildSecurityAssociation()

				// Allocate SPI
				var spi uint32
				spiByte := make([]byte, 4)
				for {
					randomUint64 := ike_handler.GenerateRandomNumber().Uint64()
					if _, ok := tngfSelf.ChildSA.Load(uint32(randomUint64)); !ok {
						spi = uint32(randomUint64)
						break
					}
				}
				binary.BigEndian.PutUint32(spiByte, spi)

				// First Proposal - Proposal No.1
				proposal := requestSA.Proposals.BuildProposal(1, ike_message.TypeESP, spiByte)

				// Encryption transform
				proposal.EncryptionAlgorithm.BuildTransform(
					ike_message.TypeEncryptionAlgorithm, ike_message.ENCR_NULL, nil, nil, nil)
				// Integrity transform
				if pduSession.SecurityIntegrity {
					proposal.IntegrityAlgorithm.BuildTransform(
						ike_message.TypeIntegrityAlgorithm, ike_message.AUTH_HMAC_SHA1_96, nil, nil, nil)
				}

				// RFC 7296
				// Diffie-Hellman transform is optional in CREATE_CHILD_SA
				// proposal.DiffieHellmanGroup.BuildTransform(
				// 	ike_message.TypeDiffieHellmanGroup, ike_message.DH_1024_BIT_MODP, nil, nil, nil)

				// ESN transform
				proposal.ExtendedSequenceNumbers.BuildTransform(
					ike_message.TypeExtendedSequenceNumbers, ike_message.ESN_NO, nil, nil, nil)

				tngfUe.CreateHalfChildSA(ikeMessage.MessageID, spi, pduSessionID)

				// Build Nonce
				nonceData := ike_handler.GenerateRandomNumber().Bytes()
				ikePayload.BuildNonce(nonceData)

				// Store nonce into context
				ikeSecurityAssociation.ConcatenatedNonce = nonceData

				// TSi
				tngfIPAddr := net.ParseIP(tngfSelf.IPSecGatewayAddress)
				tsi := ikePayload.BuildTrafficSelectorInitiator()
				tsi.TrafficSelectors.BuildIndividualTrafficSelector(
					ike_message.TS_IPV4_ADDR_RANGE, ike_message.IPProtocolAll,
					0, 65535, tngfIPAddr.To4(), tngfIPAddr.To4())

				// TSr
				ueIPAddr := tngfUe.IPSecInnerIP
				tsr := ikePayload.BuildTrafficSelectorResponder()
				tsr.TrafficSelectors.BuildIndividualTrafficSelector(
					ike_message.TS_IPV4_ADDR_RANGE, ike_message.IPProtocolAll,
					0, 65535, ueIPAddr.To4(), ueIPAddr.To4())

				// Notify-Qos
				ikePayload.BuildNotify5G_QOS_INFO(uint8(pduSessionID), pduSession.QFIList, true, false, 0)

				// Notify-UP_IP_ADDRESS
				ikePayload.BuildNotifyUP_IP4_ADDRESS(tngfSelf.IPSecGatewayAddress)

				if err := ike_handler.EncryptProcedure(
					tngfUe.TNGFIKESecurityAssociation, ikePayload, ikeMessage); err != nil {
					ngapLog.Errorf("Encrypting IKE message failed: %+v", err)
					tngfUe.TemporaryPDUSessionSetupData.UnactivatedPDUSession = tngfUe.
						TemporaryPDUSessionSetupData.UnactivatedPDUSession[1:]
					cause = buildCause(&ie.CauseTransport{Value: ie.CauseTransportPresentTransportResourceUnavailable})
					transfer, pdu_err := ngap_message.BuildPDUSessionResourceSetupUnsuccessfulTransfer(*cause, nil)
					if pdu_err != nil {
						ngapLog.Errorf("Build PDU Session Resource Setup Unsuccessful Transfer Failed: %+v", pdu_err)
						continue
					}
					ngap_message.AppendPDUSessionResourceFailedToSetupListSURes(
						tngfUe.TemporaryPDUSessionSetupData.FailedListSURes,
						pduSessionID, transfer)
					continue
				}
				ike_handler.SendIKEMessageToUE(tngfUe.IKEConnection.Conn, tngfUe.IKEConnection.TNGFAddr,
					tngfUe.IKEConnection.UEAddr, ikeMessage)
				break
			} else {
				// Send PDU Session Resource Setup Response to AMF
				ngap_message.SendPDUSessionResourceSetupResponse(amf, tngfUe,
					tngfUe.TemporaryPDUSessionSetupData.SetupListSURes,
					tngfUe.TemporaryPDUSessionSetupData.FailedListSURes, nil)
				break
			}
		}

		// TS 23.501 4.12.5 Requested PDU Session Establishment via Untrusted non-3GPP Access
		// After all IPsec Child SAs are established, the TNGF shall forward to UE via the signaling IPsec SA
		// the PDU Session Establishment Accept message
		if pduSessionEstablishmentAccept != nil {
			nasEnv := encapNasMsgToEnvelope(pduSessionEstablishmentAccept)

			// Cache the pduSessionEstablishmentAccept and forward to the UE after all CREATE_CHILD_SAs finish
			tngfUe.TemporaryCachedNASMessage = nasEnv
		}
	}
	metricStatusOk = true
}

func HandlePDUSessionResourceModifyRequest(amf *context.TNGFAMF, message *ngapMessage.PDUSessionResourceModifyRequest) {
	ngapLog.Infoln("[TNGF] Handle PDU Session Resource Modify Request")

	// if amf == nil {
	// 	ngapLog.Error("Corresponding AMF context not found")
	// 	return
	// }

	// var amfUeNgapID *ngapType.AMFUENGAPID
	// var ranUeNgapID *ngapType.RANUENGAPID
	// var pduSessionResourceModifyListModReq *ngapType.PDUSessionResourceModifyListModReq
	// var iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList
	//
	// var cause *ngapType.Cause
	// metricStatusOk := false
	// defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	// var tngfUe *context.TNGFUe
	// tngfSelf := context.TNGFSelf()

	// if message == nil {
	// 	ngapLog.Error("NGAP Message is nil")
	// 	return
	// }

	// initiatingMessage := message.InitiatingMessage
	// if initiatingMessage == nil {
	// 	ngapLog.Error("Initiating Message is nil")
	// 	return
	// }

	// pduSessionResourceModifyRequest := initiatingMessage.Value.PDUSessionResourceModifyRequest
	// if pduSessionResourceModifyRequest == nil {
	// 	ngapLog.Error("PDUSessionResourceModifyRequest is nil")
	// 	return
	// }

	// for _, ie := range pduSessionResourceModifyRequest.ProtocolIEs.List {
	// 	switch ie.Id.Value {
	// 	case ngapType.ProtocolIEIDAMFUENGAPID:
	// 		ngapLog.Traceln("[NGAP] Decode IE AMFUENGAPID")
	// 		amfUeNgapID = ie.Value.AMFUENGAPID
	// 		if amfUeNgapID == nil {
	// 			ngapLog.Error("AMFUENGAPID is nil")
	// 			item := buildCriticalityDiagnosticsIEItem(
	// 				ngapType.CriticalityPresentReject, ie.Id.Value, ngapType.TypeOfErrorPresentMissing)
	// 			iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	// 		}
	// 	case ngapType.ProtocolIEIDRANUENGAPID:
	// 		ngapLog.Traceln("[NGAP] Decode IE RANUENGAPID")
	// 		ranUeNgapID = ie.Value.RANUENGAPID
	// 		if ranUeNgapID == nil {
	// 			ngapLog.Error("RANUENGAPID is nil")
	// 			item := buildCriticalityDiagnosticsIEItem(
	// 				ngapType.CriticalityPresentReject, ie.Id.Value, ngapType.TypeOfErrorPresentMissing)
	// 			iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	// 		}
	// 	case ngapType.ProtocolIEIDPDUSessionResourceModifyListModReq:
	// 		ngapLog.Traceln("[NGAP] Decode IE PDUSessionResourceModifyListModReq")
	// 		pduSessionResourceModifyListModReq = ie.Value.PDUSessionResourceModifyListModReq
	// 		if pduSessionResourceModifyListModReq == nil {
	// 			ngapLog.Error("PDUSessionResourceModifyListModReq is nil")
	// 			item := buildCriticalityDiagnosticsIEItem(
	// 				ngapType.CriticalityPresentReject, ie.Id.Value, ngapType.TypeOfErrorPresentMissing)
	// 			iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	// 		}
	// 	}
	// }

	// if len(iesCriticalityDiagnostics.List) > 0 {
	// 	criticalityDiagnostics := buildCriticalityDiagnostics(nil, nil, nil, &iesCriticalityDiagnostics)
	// 	ngap_message.SendPDUSessionResourceModifyResponse(amf, nil, nil, nil, &criticalityDiagnostics)
	// 	return
	// }

	// if (amfUeNgapID != nil) && (ranUeNgapID != nil) {
	// 	// Find UE context
	// 	var ok bool
	// 	tngfUe, ok = tngfSelf.UePoolLoad(ranUeNgapID.Value)
	// 	if !ok {
	// 		ngapLog.Errorf("Unknown local UE NGAP ID. RanUENGAPID: %d", ranUeNgapID.Value)
	// 		// TODO: build cause and send error indication
	// 		// Cause: Unknown local UE NGAP ID
	// 		return
	// 	} else {
	// 		if tngfUe.AmfUeNgapId != amfUeNgapID.Value {
	// 			// TODO: build cause and send error indication
	// 			// Cause: Inconsistent remote UE NGAP ID
	// 			return
	// 		}
	// 	}
	// }

	// responseList := new(ngapType.PDUSessionResourceModifyListModRes)
	// failedListModRes := new(ngapType.PDUSessionResourceFailedToModifyListModRes)
	// if pduSessionResourceModifyListModReq != nil {
	// 	var pduSession *context.PDUSession
	// 	for _, item := range pduSessionResourceModifyListModReq.List {
	// 		pduSessionID := item.PDUSessionID.Value
	// 		// TODO: send NAS to UE
	// 		// pduSessionNasPdu := item.NASPDU
	// 		transfer := ngapType.PDUSessionResourceModifyRequestTransfer{}
	// 		err := aper.UnmarshalWithParams(item.PDUSessionResourceModifyRequestTransfer, transfer, "valueExt")
	// 		if err != nil {
	// 			ngapLog.Errorf(
	// 				"[PDUSessionID: %d] PDUSessionResourceModifyRequestTransfer Decode Error: %+v\n", pduSessionID, err)
	// 		}

	// 		if pduSession = tngfUe.FindPDUSession(pduSessionID); pduSession == nil {
	// 			ngapLog.Errorf("[PDUSessionID: %d] Unknown PDU session ID", pduSessionID)

	// 			cause = buildCause(ngapType.CausePresentRadioNetwork, ngapType.CauseRadioNetworkPresentUnknownPDUSessionID)
	// 			unsuccessfulTransfer, buildErr := ngap_message.BuildPDUSessionResourceModifyUnsuccessfulTransfer(*cause, nil)
	// 			if buildErr != nil {
	// 				ngapLog.Errorf("Build PDUSessionResourceModifyUnsuccessfulTransfer Error: %+v\n", buildErr)
	// 			}
	//			ngap_message.AppendPDUSessionResourceFailedToModifyListModRes(
	//				failedListModRes, pduSessionID, unsuccessfulTransfer)
	// 			continue
	// 		}

	// 		success, resTransfer := handlePDUSessionResourceModifyRequestTransfer(pduSession, transfer)
	// 		if success {
	// 			ngap_message.AppendPDUSessionResourceModifyListModRes(responseList, pduSessionID, resTransfer)
	// 		} else {
	// 			ngap_message.AppendPDUSessionResourceFailedToModifyListModRes(failedListModRes, pduSessionID, resTransfer)
	// 		}
	// 	}
	// }

	// ngap_message.SendPDUSessionResourceModifyResponse(amf, tngfUe, responseList, failedListModRes, nil)
	// metricStatusOk = true
}

// temporarily unused function
// nolint
func handlePDUSessionResourceModifyRequestTransfer(
	pduSession *context.PDUSession, transfer ie.PDUSessionResourceModifyRequestTransfer) (
	success bool, responseTransfer []byte,
) {
	ngapLog.Trace("[TNGF] Handle PDU Session Resource Modify Request Transfer")

	// var pduSessionAMBR *ngapType.PDUSessionAggregateMaximumBitRate
	// var ulNGUUPTNLModifyList *ngapType.ULNGUUPTNLModifyList
	// var networkInstance *ngapType.NetworkInstance
	// var qosFlowAddOrModifyRequestList *ngapType.QosFlowAddOrModifyRequestList
	// var qosFlowToReleaseList *ngapType.QosFlowListWithCause
	// // var additionalULNGUUPTNLInformation *ngapType.UPTransportLayerInformation

	// var iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList

	// // used for building response transfer
	// var resDLNGUUPTNLInfo *ngapType.UPTransportLayerInformation
	// var resULNGUUPTNLInfo *ngapType.UPTransportLayerInformation
	// var resQosFlowAddOrModifyRequestList ngapType.QosFlowAddOrModifyResponseList
	// var resQosFlowFailedToAddOrModifyList ngapType.QosFlowListWithCause

	// var cause *ngapType.Cause
	// metricStatusOk := false
	// defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	// for _, ie := range transfer.ProtocolIEs.List {
	// 	switch ie.Id.Value {
	// 	case ngapType.ProtocolIEIDPDUSessionAggregateMaximumBitRate:
	// 		ngapLog.Traceln("[NGAP] Decode IE PDUSessionAggregateMaximumBitRate")
	// 		pduSessionAMBR = ie.Value.PDUSessionAggregateMaximumBitRate
	// 	case ngapType.ProtocolIEIDULNGUUPTNLModifyList:
	// 		ngapLog.Traceln("[NGAP] Decode IE ULNGUUPTNLModifyList")
	// 		ulNGUUPTNLModifyList = ie.Value.ULNGUUPTNLModifyList
	// 		if ulNGUUPTNLModifyList != nil && len(ulNGUUPTNLModifyList.List) == 0 {
	// 			ngapLog.Error("ULNGUUPTNLModifyList should have at least one element")
	// 			item := buildCriticalityDiagnosticsIEItem(
	// 				ngapType.CriticalityPresentReject, ie.Id.Value, ngapType.TypeOfErrorPresentMissing)
	// 			iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	// 		}
	// 	case ngapType.ProtocolIEIDNetworkInstance:
	// 		ngapLog.Traceln("[NGAP] Decode IE NetworkInstance")
	// 		networkInstance = ie.Value.NetworkInstance
	// 	case ngapType.ProtocolIEIDQosFlowAddOrModifyRequestList:
	// 		ngapLog.Traceln("[NGAP] Decode IE QosFLowAddOrModifyRequestList")
	// 		qosFlowAddOrModifyRequestList = ie.Value.QosFlowAddOrModifyRequestList
	// 		if qosFlowAddOrModifyRequestList != nil && len(qosFlowAddOrModifyRequestList.List) == 0 {
	// 			ngapLog.Error("QosFlowAddOrModifyRequestList should have at least one element")
	// 			item := buildCriticalityDiagnosticsIEItem(
	// 				ngapType.CriticalityPresentReject, ie.Id.Value, ngapType.TypeOfErrorPresentMissing)
	// 			iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	// 		}
	// 	case ngapType.ProtocolIEIDQosFlowToReleaseList:
	// 		ngapLog.Traceln("[NGAP] Decode IE QosFlowToReleaseList")
	// 		qosFlowToReleaseList = ie.Value.QosFlowToReleaseList
	// 		if qosFlowToReleaseList != nil && len(qosFlowToReleaseList.List) == 0 {
	// 			ngapLog.Error("qosFlowToReleaseList should have at least one element")
	// 			item := buildCriticalityDiagnosticsIEItem(
	// 				ngapType.CriticalityPresentReject, ie.Id.Value, ngapType.TypeOfErrorPresentMissing)
	// 			iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	// 		}
	// 	case ngapType.ProtocolIEIDAdditionalULNGUUPTNLInformation:
	// 		ngapLog.Traceln("[NGAP] Decode IE AdditionalULNGUUPTNLInformation")
	// 		// additionalULNGUUPTNLInformation = ie.Value.AdditionalULNGUUPTNLInformation
	// 	}
	// }

	// if len(iesCriticalityDiagnostics.List) != 0 {
	// 	// build unsuccessful transfer
	// 	cause = buildCause(ngapType.CausePresentProtocol, ngapType.CauseProtocolPresentAbstractSyntaxErrorReject)
	// 	criticalityDiagnostics := buildCriticalityDiagnostics(nil, nil, nil, &iesCriticalityDiagnostics)
	// 	unsuccessfulTransfer, err :=
	// 		ngap_message.BuildPDUSessionResourceModifyUnsuccessfulTransfer(*cause, &criticalityDiagnostics)
	// 	if err != nil {
	// 		ngapLog.Errorf("Build PDUSessionResourceModifyUnsuccessfulTransfer Error: %+v\n", err)
	// 	}

	// 	responseTransfer = unsuccessfulTransfer
	// 	return
	// }

	// if ulNGUUPTNLModifyList != nil {
	// 	updateItem := ulNGUUPTNLModifyList.List[0]

	// 	// TODO: update GTP tunnel

	// 	ngapLog.Info("Update uplink NG-U user plane tunnel information")

	// 	resULNGUUPTNLInfo = &updateItem.ULNGUUPTNLInformation
	// 	resDLNGUUPTNLInfo = &updateItem.DLNGUUPTNLInformation
	// }

	// if qosFlowAddOrModifyRequestList != nil {
	// 	for _, updateItem := range qosFlowAddOrModifyRequestList.List {
	// 		target, ok := pduSession.QosFlows[updateItem.QosFlowIdentifier.Value]
	// 		if ok {
	// 			ngapLog.Trace("Update qos flow level qos parameters")

	// 			target.Parameters = *updateItem.QosFlowLevelQosParameters

	// 			item := ngapType.QosFlowAddOrModifyResponseItem{
	// 				QosFlowIdentifier: updateItem.QosFlowIdentifier,
	// 			}

	// 			resQosFlowAddOrModifyRequestList.List = append(resQosFlowAddOrModifyRequestList.List, item)
	// 		} else {
	// 			ngapLog.Errorf("Requested Qos flow not found, QosFlowID: %d", updateItem.QosFlowIdentifier)

	// 			cause = buildCause(
	// 				ngapType.CausePresentRadioNetwork, ngapType.CauseRadioNetworkPresentUnkownQosFlowID)

	// 			item := ngapType.QosFlowWithCauseItem{
	// 				QosFlowIdentifier: updateItem.QosFlowIdentifier,
	// 				Cause:             *cause,
	// 			}

	// 			resQosFlowFailedToAddOrModifyList.List = append(resQosFlowFailedToAddOrModifyList.List, item)
	// 		}
	// 	}
	// }

	// if pduSessionAMBR != nil {
	// 	ngapLog.Trace("Store PDU session AMBR")
	// 	pduSession.Ambr = pduSessionAMBR
	// }

	// if networkInstance != nil {
	// 	// Used to select transport layer resource
	// 	ngapLog.Trace("Store network instance")
	// 	pduSession.NetworkInstance = networkInstance
	// }

	// if qosFlowToReleaseList != nil {
	// 	for _, releaseItem := range qosFlowToReleaseList.List {
	// 		_, ok := pduSession.QosFlows[releaseItem.QosFlowIdentifier.Value]
	// 		if ok {
	// 			ngapLog.Tracef("Delete QosFlow. ID: %d", releaseItem.QosFlowIdentifier.Value)
	// 			printAndGetCause(&releaseItem.Cause)
	// 			delete(pduSession.QosFlows, releaseItem.QosFlowIdentifier.Value)
	// 		}
	// 	}
	// }

	// // if additionalULNGUUPTNLInformation != nil {
	// // TODO: forward AdditionalULNGUUPTNLInfomation to S-NG-RAN
	// // }

	// encodeData, err := ngap_message.BuildPDUSessionResourceModifyResponseTransfer(
	// 	resULNGUUPTNLInfo, resDLNGUUPTNLInfo, &resQosFlowAddOrModifyRequestList, &resQosFlowFailedToAddOrModifyList)
	// if err != nil {
	// 	ngapLog.Errorf("Build PDUSessionResourceModifyTransfer Error: %+v\n", err)
	// }

	// success = true
	// responseTransfer = encodeData
	// metricStatusOk = true

	return success, responseTransfer
}

func HandlePDUSessionResourceModifyConfirm(amf *context.TNGFAMF, message *ngapMessage.PDUSessionResourceModifyConfirm) {
	ngapLog.Infoln("[TNGF] Handle PDU Session Resource Modify Confirm")

	// var aMFUENGAPID *ngapType.AMFUENGAPID
	// var rANUENGAPID *ngapType.RANUENGAPID
	// var pDUSessionResourceModifyListModCfm *ngapType.PDUSessionResourceModifyListModCfm
	// var pDUSessionResourceFailedToModifyListModCfm *ngapType.PDUSessionResourceFailedToModifyListModCfm
	// var criticalityDiagnostics *ngapType.CriticalityDiagnostics
	// var iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList

	// var cause *ngapType.Cause
	// metricStatusOk := false
	// defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	// if amf == nil {
	// 	ngapLog.Error("AMF Context is nil")
	// 	return
	// }

	// if message == nil {
	// 	ngapLog.Error("NGAP Message is nil")
	// 	return
	// }

	// successfulOutcome := message.SuccessfulOutcome
	// if successfulOutcome == nil {
	// 	ngapLog.Error("Successful Outcome is nil")
	// 	return
	// }

	// pDUSessionResourceModifyConfirm := successfulOutcome.Value.PDUSessionResourceModifyConfirm
	// if pDUSessionResourceModifyConfirm == nil {
	// 	ngapLog.Error("pDUSessionResourceModifyConfirm is nil")
	// 	return
	// }

	// for _, ie := range pDUSessionResourceModifyConfirm.ProtocolIEs.List {
	// 	switch ie.Id.Value {
	// 	case ngapType.ProtocolIEIDAMFUENGAPID:
	// 		ngapLog.Traceln("[NGAP] Decode IE AMFUENGAPID")
	// 		aMFUENGAPID = ie.Value.AMFUENGAPID
	// 	case ngapType.ProtocolIEIDRANUENGAPID:
	// 		ngapLog.Traceln("[NGAP] Decode IE RANUENGAPID")
	// 		rANUENGAPID = ie.Value.RANUENGAPID
	// 	case ngapType.ProtocolIEIDPDUSessionResourceModifyListModCfm:
	// 		ngapLog.Traceln("[NGAP] Decode IE PDUSessionResourceModifyListModCfm")
	// 		pDUSessionResourceModifyListModCfm = ie.Value.PDUSessionResourceModifyListModCfm
	// 	case ngapType.ProtocolIEIDPDUSessionResourceFailedToModifyListModCfm:
	// 		ngapLog.Traceln("[NGAP] Decode IE PDUSessionResourceFailedToModifyListModCfm")
	// 		pDUSessionResourceFailedToModifyListModCfm = ie.Value.PDUSessionResourceFailedToModifyListModCfm
	// 	case ngapType.ProtocolIEIDCriticalityDiagnostics:
	// 		ngapLog.Traceln("[NGAP] Decode IE CriticalityDiagnostics")
	// 		criticalityDiagnostics = ie.Value.CriticalityDiagnostics
	// 	}
	// }

	// var ue *context.TNGFUe
	// tngfSelf := context.TNGFSelf()

	// if rANUENGAPID != nil {
	// 	var ok bool
	// 	ue, ok = tngfSelf.UePoolLoad(rANUENGAPID.Value)
	// 	if !ok {
	// 		ngapLog.Errorf("Unknown local UE NGAP ID. RanUENGAPID: %d", rANUENGAPID.Value)
	// 		return
	// 	}
	// }
	// if aMFUENGAPID != nil {
	// 	if ue != nil {
	// 		if ue.AmfUeNgapId != aMFUENGAPID.Value {
	// 			ngapLog.Errorf("Inconsistent remote UE NGAP ID, AMFUENGAPID: %d, ue.AmfUeNgapId: %d",
	// 				aMFUENGAPID.Value, ue.AmfUeNgapId)
	// 			return
	// 		}
	// 	} else {
	// 		ue = amf.FindUeByAmfUeNgapID(aMFUENGAPID.Value)
	// 		if ue == nil {
	// 			ngapLog.Errorf("Inconsistent remote UE NGAP ID, AMFUENGAPID: %d, ue.AmfUeNgapId: %d",
	// 				aMFUENGAPID.Value, ue.AmfUeNgapId)
	// 			return
	// 		}
	// 	}
	// }
	// if ue == nil {
	// 	ngapLog.Warn("RANUENGAPID and  AMFUENGAPID are both nil")
	// 	return
	// }
	// if pDUSessionResourceModifyListModCfm != nil {
	// 	for _, item := range pDUSessionResourceModifyListModCfm.List {
	// 		pduSessionId := item.PDUSessionID.Value
	// 		ngapLog.Tracef("PDU Session Id[%d] in Pdu Session Resource Modification Confrim List", pduSessionId)
	// 		sess, exist := ue.PduSessionList[pduSessionId]
	// 		if !exist {
	// 			ngapLog.Warnf("PDU Session Id[%d] is not exist in Ue[ranUeNgapId:%d]", pduSessionId, ue.RanUeNgapId)
	// 		} else {
	// 			transfer := ngapType.PDUSessionResourceModifyConfirmTransfer{}
	// 			err := aper.UnmarshalWithParams(item.PDUSessionResourceModifyConfirmTransfer, &transfer, "valueExt")
	// 			if err != nil {
	// 				ngapLog.Warnf("[PDUSessionID: %d] PDUSessionResourceSetupRequestTransfer Decode Error: %+v\n",
	// 					pduSessionId, err)
	// 			} else if transfer.QosFlowFailedToModifyList != nil {
	// 				for _, flow := range transfer.QosFlowFailedToModifyList.List {
	// 					ngapLog.Warnf("Delete QFI[%d] due to Qos Flow Failure in Pdu Session Resource Modification Confrim List",
	// 						flow.QosFlowIdentifier.Value)
	// 					delete(sess.QosFlows, flow.QosFlowIdentifier.Value)
	// 				}
	// 			}
	// 		}
	// 	}
	// }
	// if pDUSessionResourceFailedToModifyListModCfm != nil {
	// 	for _, item := range pDUSessionResourceFailedToModifyListModCfm.List {
	// 		pduSessionId := item.PDUSessionID.Value
	// 		transfer := ngapType.PDUSessionResourceModifyIndicationUnsuccessfulTransfer{}
	//		err := aper.UnmarshalWithParams(
	//			item.PDUSessionResourceModifyIndicationUnsuccessfulTransfer, &transfer, "valueExt")
	// 		if err != nil {
	// 			ngapLog.Warnf("[PDUSessionID: %d] PDUSessionResourceModifyIndicationUnsuccessfulTransfer Decode Error: %+v\n",
	// 				pduSessionId, err)
	// 		} else {
	// 			printAndGetCause(&transfer.Cause)
	// 		}
	//		ngapLog.Tracef(
	//			"Release PDU Session Id[%d] due to PDU Session Resource Modify Indication Unsuccessful",
	//			pduSessionId)
	// 		delete(ue.PduSessionList, pduSessionId)
	// 	}
	// }

	// if criticalityDiagnostics != nil {
	// 	printCriticalityDiagnostics(criticalityDiagnostics)
	// }
	// metricStatusOk = true
}

func HandlePDUSessionResourceReleaseCommand(
	amf *context.TNGFAMF,
	message *ngapMessage.PDUSessionResourceReleaseCommand,
) {
	ngapLog.Infoln("[TNGF] Handle PDU Session Resource Release Command")

	var cause *ie.Cause
	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.PDUSESSION_RESOURCE_RELEASE_COMMAND, &metricStatusOk, cause)

	if amf == nil {
		ngapLog.Error("AMF Context is nil")
		return
	}
	if message == nil {
		ngapLog.Error("NGAP Message is nil")
		return
	}
	if message.AMFUENGAPID == nil {
		ngapLog.Error("AMFUENGAPID is nil")
		return
	}
	if message.RANUENGAPID == nil {
		ngapLog.Error("RANUENGAPID is nil")
		return
	}
	if message.PDUSessionResourceToReleaseListRelCmd == nil {
		ngapLog.Error("PDUSessionResourceToReleaseListRelCmd is nil")
		return
	}

	tngfSelf := context.TNGFSelf()
	ue, ok := tngfSelf.UePoolLoad(message.RANUENGAPID.Value)
	if !ok {
		ngapLog.Errorf("Unknown local UE NGAP ID. RanUENGAPID: %d", message.RANUENGAPID.Value)
		cause = buildCause(&ie.CauseRadioNetwork{Value: ie.CauseRadioNetworkPresentUnknownLocalUENGAPID})
		ngap_message.SendErrorIndication(amf, nil, nil, cause, nil)
		return
	}

	if ue.AmfUeNgapId != message.AMFUENGAPID.Value {
		ngapLog.Errorf(
			"Inconsistent remote UE NGAP ID, AMFUENGAPID: %d, ue.AmfUeNgapId: %d",
			message.AMFUENGAPID.Value, ue.AmfUeNgapId,
		)
		cause = buildCause(&ie.CauseRadioNetwork{Value: ie.CauseRadioNetworkPresentInconsistentRemoteUENGAPID})
		ngap_message.SendErrorIndication(amf, nil, &message.RANUENGAPID.Value, cause, nil)
		return
	}

	releaseList := ie.PDUSessionResourceReleasedListRelRes{}
	for _, item := range message.PDUSessionResourceToReleaseListRelCmd.List {
		if item.PDUSessionID == nil {
			ngapLog.Warn("PDUSessionID is nil in PDUSessionResourceToReleaseListRelCmd item")
			continue
		}

		pduSessionId := item.PDUSessionID.Value
		ngapLog.Tracef("Processing release for PDU Session Id[%d]", pduSessionId)

		var childSAToDelete *context.ChildSecurityAssociation
		ue.RangeChildSA(func(_ uint32, childSA *context.ChildSecurityAssociation) {
			if childSAToDelete != nil {
				return
			}

			for _, id := range childSA.PDUSessionIds {
				if id == pduSessionId {
					childSAToDelete = childSA
					break
				}
			}
		})

		if childSAToDelete != nil {
			if ue.TNGFIKESecurityAssociation != nil {
				ike_handler.SendIKEDelete(ue.TNGFIKESecurityAssociation, childSAToDelete)
				tngfSelf.ChildSA.Delete(childSAToDelete.InboundSPI)
				ue.DeleteChildSA(childSAToDelete.InboundSPI)
			} else {
				ngapLog.Error("Cannot trigger IKE DELETE: IKE SA context is missing.")
			}
		} else {
			ngapLog.Warnf("No corresponding Child SA found for PDU Session ID [%d].", pduSessionId)
		}
		delete(ue.PduSessionList, pduSessionId)

		releaseItem := ie.PDUSessionResourceReleasedItemRelRes{
			PDUSessionID: item.PDUSessionID,
			PDUSessionResourceReleaseResponseTransfer: getPDUSessionResourceReleaseResponseTransfer(),
		}
		releaseList.List = append(releaseList.List, releaseItem)
	}
	ngap_message.SendPDUSessionResourceReleaseResponse(amf, ue, releaseList, nil)
	metricStatusOk = true
}

func HandleErrorIndication(amf *context.TNGFAMF, message *ngapMessage.ErrorIndication) {
	ngapLog.Infoln("[TNGF] Handle Error Indication")

	// var aMFUENGAPID *ngapType.AMFUENGAPID
	// var rANUENGAPID *ngapType.RANUENGAPID
	// var cause *ngapType.Cause
	// var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	// metricStatusOk := false
	// defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	// if amf == nil {
	// 	ngapLog.Error("Corresponding AMF context not found")
	// 	return
	// }
	// if message == nil {
	// 	ngapLog.Error("NGAP Message is nil")
	// 	return
	// }
	// initiatingMessage := message.InitiatingMessage
	// if initiatingMessage == nil {
	// 	ngapLog.Error("InitiatingMessage is nil")
	// 	return
	// }
	// errorIndication := initiatingMessage.Value.ErrorIndication
	// if errorIndication == nil {
	// 	ngapLog.Error("ErrorIndication is nil")
	// 	return
	// }

	// for _, ie := range errorIndication.ProtocolIEs.List {
	// 	switch ie.Id.Value {
	// 	case ngapType.ProtocolIEIDAMFUENGAPID:
	// 		aMFUENGAPID = ie.Value.AMFUENGAPID
	// 		ngapLog.Trace("[NGAP] Decode IE AmfUeNgapID")
	// 	case ngapType.ProtocolIEIDRANUENGAPID:
	// 		rANUENGAPID = ie.Value.RANUENGAPID
	// 		ngapLog.Trace("[NGAP] Decode IE RanUeNgapID")
	// 	case ngapType.ProtocolIEIDCause:
	// 		cause = ie.Value.Cause
	// 		ngapLog.Trace("[NGAP] Decode IE Cause")
	// 	case ngapType.ProtocolIEIDCriticalityDiagnostics:
	// 		criticalityDiagnostics = ie.Value.CriticalityDiagnostics
	// 		ngapLog.Trace("[NGAP] Decode IE CriticalityDiagnostics")
	// 	}
	// }

	// if cause == nil && criticalityDiagnostics == nil {
	// 	ngapLog.Error("Both Cause IE and CriticalityDiagnostics IE are nil, should have at least one")
	// 	return
	// }

	// if (aMFUENGAPID == nil) != (rANUENGAPID == nil) {
	// 	ngapLog.Error("One of UE NGAP ID is not included in this message")
	// 	return
	// }

	// if (aMFUENGAPID != nil) && (rANUENGAPID != nil) {
	// 	ngapLog.Trace("UE-associated procedure error")
	// 	ngapLog.Warnf("AMF UE NGAP ID is defined, value = %d", aMFUENGAPID.Value)
	// 	ngapLog.Warnf("RAN UE NGAP ID is defined, value = %d", rANUENGAPID.Value)
	// }

	// if cause != nil {
	// 	printAndGetCause(cause)
	// }

	// if criticalityDiagnostics != nil {
	// 	printCriticalityDiagnostics(criticalityDiagnostics)
	// }

	// // TODO: handle error based on cause/criticalityDiagnostics
	// metricStatusOk = true
}

func HandleUERadioCapabilityCheckRequest(amf *context.TNGFAMF, message *ngapMessage.UERadioCapabilityCheckRequest) {
	ngapLog.Infoln("[TNGF] Handle UE Radio Capability Check Request")
	// var aMFUENGAPID *ngapType.AMFUENGAPID
	// var rANUENGAPID *ngapType.RANUENGAPID
	// var uERadioCapability *ngapType.UERadioCapability

	// var iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList
	//
	// var cause *ngapType.Cause
	// metricStatusOk := false
	// defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	// if amf == nil {
	// 	ngapLog.Error("AMF Context is nil")
	// 	return
	// }

	// if message == nil {
	// 	ngapLog.Error("NGAP Message is nil")
	// 	return
	// }

	// initiatingMessage := message.InitiatingMessage
	// if initiatingMessage == nil {
	// 	ngapLog.Error("InitiatingMessage is nil")
	// 	return
	// }

	// uERadioCapabilityCheckRequest := initiatingMessage.Value.UERadioCapabilityCheckRequest
	// if uERadioCapabilityCheckRequest == nil {
	// 	ngapLog.Error("uERadioCapabilityCheckRequest is nil")
	// 	return
	// }

	// for _, ie := range uERadioCapabilityCheckRequest.ProtocolIEs.List {
	// 	switch ie.Id.Value {
	// 	case ngapType.ProtocolIEIDAMFUENGAPID:
	// 		ngapLog.Traceln("[NGAP] Decode IE AMFUENGAPID")
	// 		aMFUENGAPID = ie.Value.AMFUENGAPID
	// 		if aMFUENGAPID == nil {
	// 			ngapLog.Error("AMFUENGAPID is nil")
	// 			item := buildCriticalityDiagnosticsIEItem(
	// 				ngapType.CriticalityPresentReject, ie.Id.Value, ngapType.TypeOfErrorPresentMissing)
	// 			iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	// 		}
	// 	case ngapType.ProtocolIEIDRANUENGAPID:
	// 		ngapLog.Traceln("[NGAP] Decode IE RANUENGAPID")
	// 		rANUENGAPID = ie.Value.RANUENGAPID
	// 		if rANUENGAPID == nil {
	// 			ngapLog.Error("RANUENGAPID is nil")
	// 			item := buildCriticalityDiagnosticsIEItem(
	// 				ngapType.CriticalityPresentReject, ie.Id.Value, ngapType.TypeOfErrorPresentMissing)
	// 			iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	// 		}
	// 	case ngapType.ProtocolIEIDUERadioCapability:
	// 		ngapLog.Traceln("[NGAP] Decode IE UERadioCapability")
	// 		uERadioCapability = ie.Value.UERadioCapability
	// 	}
	// }

	// if len(iesCriticalityDiagnostics.List) > 0 {
	// 	procudureCode := ngapType.ProcedureCodeUERadioCapabilityCheck
	// 	trigger := ngapType.TriggeringMessagePresentInitiatingMessage
	// 	criticality := ngapType.CriticalityPresentReject
	// 	criticalityDiagnostics := buildCriticalityDiagnostics(
	// 		&procudureCode, &trigger, &criticality, &iesCriticalityDiagnostics)
	// 	ngap_message.SendErrorIndication(amf, nil, nil, nil, &criticalityDiagnostics)
	// 	return
	// }

	// tngfSelf := context.TNGFSelf()
	// ue, ok := tngfSelf.UePoolLoad(rANUENGAPID.Value)
	// if !ok {
	// 	ngapLog.Errorf("Unknown local UE NGAP ID. RanUENGAPID: %d", rANUENGAPID.Value)
	// 	cause = buildCause(ngapType.CausePresentRadioNetwork, ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID)
	// 	ngap_message.SendErrorIndication(amf, nil, nil, cause, nil)
	// 	return
	// }

	// ue.RadioCapability = uERadioCapability
	// metricStatusOk = true
}

func HandleAMFConfigurationUpdate(amf *context.TNGFAMF, message *ngapMessage.AMFConfigurationUpdate) {
	ngapLog.Infoln("[TNGF] Handle AMF Configuration Updaet")

	// var aMFName *ngapType.AMFName
	// var servedGUAMIList *ngapType.ServedGUAMIList
	// var relativeAMFCapacity *ngapType.RelativeAMFCapacity
	// var pLMNSupportList *ngapType.PLMNSupportList
	// var aMFTNLAssociationToAddList *ngapType.AMFTNLAssociationToAddList
	// var aMFTNLAssociationToRemoveList *ngapType.AMFTNLAssociationToRemoveList
	// var aMFTNLAssociationToUpdateList *ngapType.AMFTNLAssociationToUpdateList

	// var cause *ngapType.Cause
	// metricStatusOk := false
	// defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	// if amf == nil {
	// 	ngapLog.Error("AMF Context is nil")
	// 	return
	// }

	// if message == nil {
	// 	ngapLog.Error("NGAP Message is nil")
	// 	return
	// }

	// initiatingMessage := message.InitiatingMessage
	// if initiatingMessage == nil {
	// 	ngapLog.Error("InitiatingMessage is nil")
	// 	return
	// }

	// aMFConfigurationUpdate := initiatingMessage.Value.AMFConfigurationUpdate
	// if aMFConfigurationUpdate == nil {
	// 	ngapLog.Error("aMFConfigurationUpdate is nil")
	// 	return
	// }

	// for _, ie := range aMFConfigurationUpdate.ProtocolIEs.List {
	// 	switch ie.Id.Value {
	// 	case ngapType.ProtocolIEIDAMFName:
	// 		ngapLog.Traceln("[NGAP] Decode IE AMFName")
	// 		aMFName = ie.Value.AMFName
	// 	case ngapType.ProtocolIEIDServedGUAMIList:
	// 		ngapLog.Traceln("[NGAP] Decode IE ServedGUAMIList")
	// 		servedGUAMIList = ie.Value.ServedGUAMIList
	// 	case ngapType.ProtocolIEIDRelativeAMFCapacity:
	// 		ngapLog.Traceln("[NGAP] Decode IE RelativeAMFCapacity")
	// 		relativeAMFCapacity = ie.Value.RelativeAMFCapacity
	// 	case ngapType.ProtocolIEIDPLMNSupportList:
	// 		ngapLog.Traceln("[NGAP] Decode IE PLMNSupportList")
	// 		pLMNSupportList = ie.Value.PLMNSupportList
	// 	case ngapType.ProtocolIEIDAMFTNLAssociationToAddList:
	// 		ngapLog.Traceln("[NGAP] Decode IE AMFTNLAssociationToAddList")
	// 		aMFTNLAssociationToAddList = ie.Value.AMFTNLAssociationToAddList
	// 	case ngapType.ProtocolIEIDAMFTNLAssociationToRemoveList:
	// 		ngapLog.Traceln("[NGAP] Decode IE AMFTNLAssociationToRemoveList")
	// 		aMFTNLAssociationToRemoveList = ie.Value.AMFTNLAssociationToRemoveList
	// 	case ngapType.ProtocolIEIDAMFTNLAssociationToUpdateList:
	// 		ngapLog.Traceln("[NGAP] Decode IE AMFTNLAssociationToUpdateList")
	// 		aMFTNLAssociationToUpdateList = ie.Value.AMFTNLAssociationToUpdateList
	// 	}
	// }

	// if aMFName != nil {
	// 	amf.AMFName = aMFName
	// }
	// if servedGUAMIList != nil {
	// 	amf.ServedGUAMIList = servedGUAMIList
	// }

	// if relativeAMFCapacity != nil {
	// 	amf.RelativeAMFCapacity = relativeAMFCapacity
	// }

	// if pLMNSupportList != nil {
	// 	amf.PLMNSupportList = pLMNSupportList
	// }

	// successList := []ngapType.AMFTNLAssociationSetupItem{}
	// if aMFTNLAssociationToAddList != nil {
	// 	// TODO: Establish TNL Association with AMF
	// 	for _, item := range aMFTNLAssociationToAddList.List {
	// 		tnlItem := amf.AddAMFTNLAssociationItem(item.AMFTNLAssociationAddress)
	// 		tnlItem.TNLAddressWeightFactor = &item.TNLAddressWeightFactor.Value
	// 		if item.TNLAssociationUsage != nil {
	// 			tnlItem.TNLAssociationUsage = item.TNLAssociationUsage
	// 		}
	// 		setupItem := ngapType.AMFTNLAssociationSetupItem{
	// 			AMFTNLAssociationAddress: item.AMFTNLAssociationAddress,
	// 		}
	// 		successList = append(successList, setupItem)
	// 	}
	// }
	// if aMFTNLAssociationToRemoveList != nil {
	// 	// TODO: Remove TNL Association with AMF
	// 	for _, item := range aMFTNLAssociationToRemoveList.List {
	// 		amf.DeleteAMFTNLAssociationItem(item.AMFTNLAssociationAddress)
	// 	}
	// }
	// if aMFTNLAssociationToUpdateList != nil {
	// 	// TODO: Update TNL Association with AMF
	// 	for _, item := range aMFTNLAssociationToUpdateList.List {
	// 		tnlItem := amf.FindAMFTNLAssociationItem(item.AMFTNLAssociationAddress)
	// 		if tnlItem == nil {
	// 			continue
	// 		}
	// 		if item.TNLAddressWeightFactor != nil {
	// 			tnlItem.TNLAddressWeightFactor = &item.TNLAddressWeightFactor.Value
	// 		}
	// 		if item.TNLAssociationUsage != nil {
	// 			tnlItem.TNLAssociationUsage = item.TNLAssociationUsage
	// 		}
	// 	}
	// }

	// var setupList *ngapType.AMFTNLAssociationSetupList
	// if len(successList) > 0 {
	// 	setupList = &ngapType.AMFTNLAssociationSetupList{
	// 		List: successList,
	// 	}
	// }
	// ngap_message.SendAMFConfigurationUpdateAcknowledge(amf, setupList, nil, nil)
	// metricStatusOk = true
}

func HandleRANConfigurationUpdateAcknowledge(
	amf *context.TNGFAMF,
	message *ngapMessage.RANConfigurationUpdateAcknowledge,
) {
	ngapLog.Infoln("[TNGF] Handle RAN Configuration Update Acknowledge")

	// var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	var cause *ie.Cause
	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	// if amf == nil {
	// 	ngapLog.Error("AMF Context is nil")
	// 	return
	// }

	// if message == nil {
	// 	ngapLog.Error("NGAP Message is nil")
	// 	return
	// }

	// successfulOutcome := message.SuccessfulOutcome
	// if successfulOutcome == nil {
	// 	ngapLog.Error("SuccessfulOutcome is nil")
	// 	return
	// }

	// rANConfigurationUpdateAcknowledge := successfulOutcome.Value.RANConfigurationUpdateAcknowledge
	// if rANConfigurationUpdateAcknowledge == nil {
	// 	ngapLog.Error("rANConfigurationUpdateAcknowledge is nil")
	// 	return
	// }

	// for _, ie := range rANConfigurationUpdateAcknowledge.ProtocolIEs.List {
	// 	switch ie.Id.Value {
	// 	case ngapType.ProtocolIEIDCriticalityDiagnostics:
	// 		ngapLog.Traceln("[NGAP] Decode IE CriticalityDiagnostics")
	// 		criticalityDiagnostics = ie.Value.CriticalityDiagnostics
	// 	}
	// }

	// if criticalityDiagnostics != nil {
	// 	printCriticalityDiagnostics(criticalityDiagnostics)
	// }
	// metricStatusOk = true
}

func HandleRANConfigurationUpdateFailure(amf *context.TNGFAMF, message *ngapMessage.RANConfigurationUpdateFailure) {
	ngapLog.Infoln("[TNGF] Handle RAN Configuration Update Failure")

	// var cause *ngapType.Cause
	// var timeToWait *ngapType.TimeToWait
	// var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	// metricStatusOk := false
	// defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	// tngfSelf := context.TNGFSelf()

	// if amf == nil {
	// 	ngapLog.Error("AMF Context is nil")
	// 	return
	// }

	// if message == nil {
	// 	ngapLog.Error("NGAP Message is nil")
	// 	return
	// }

	// unsuccessfulOutcome := message.UnsuccessfulOutcome
	// if unsuccessfulOutcome == nil {
	// 	ngapLog.Error("UnsuccessfulOutcome is nil")
	// 	return
	// }

	// rANConfigurationUpdateFailure := unsuccessfulOutcome.Value.RANConfigurationUpdateFailure
	// if rANConfigurationUpdateFailure == nil {
	// 	ngapLog.Error("rANConfigurationUpdateFailure is nil")
	// 	return
	// }

	// for _, ie := range rANConfigurationUpdateFailure.ProtocolIEs.List {
	// 	switch ie.Id.Value {
	// 	case ngapType.ProtocolIEIDCause:
	// 		ngapLog.Traceln("[NGAP] Decode IE Cause")
	// 		cause = ie.Value.Cause
	// 	case ngapType.ProtocolIEIDTimeToWait:
	// 		ngapLog.Traceln("[NGAP] Decode IE TimeToWait")
	// 		timeToWait = ie.Value.TimeToWait
	// 	case ngapType.ProtocolIEIDCriticalityDiagnostics:
	// 		ngapLog.Traceln("[NGAP] Decode IE CriticalityDiagnostics")
	// 		criticalityDiagnostics = ie.Value.CriticalityDiagnostics
	// 	}
	// }

	// if cause != nil {
	// 	printAndGetCause(cause)
	// }

	// printCriticalityDiagnostics(criticalityDiagnostics)

	// var waitingTime int

	// if timeToWait != nil {
	// 	switch timeToWait.Value {
	// 	case ngapType.TimeToWaitPresentV1s:
	// 		waitingTime = 1
	// 	case ngapType.TimeToWaitPresentV2s:
	// 		waitingTime = 2
	// 	case ngapType.TimeToWaitPresentV5s:
	// 		waitingTime = 5
	// 	case ngapType.TimeToWaitPresentV10s:
	// 		waitingTime = 10
	// 	case ngapType.TimeToWaitPresentV20s:
	// 		waitingTime = 20
	// 	case ngapType.TimeToWaitPresentV60s:
	// 		waitingTime = 60
	// 	}
	// }

	// if waitingTime != 0 {
	// 	ngapLog.Infof("Wait at lease  %ds to resend RAN Configuration Update to same AMF[%s]",
	// 		waitingTime, amf.SCTPAddr)
	// 	tngfSelf.AMFReInitAvailableListStore(amf.SCTPAddr, false)
	// 	time.AfterFunc(time.Duration(waitingTime)*time.Second, func() {
	// 		ngapLog.Infof("Re-send Ran Configuration Update Message when waiting time expired")
	// 		tngfSelf.AMFReInitAvailableListStore(amf.SCTPAddr, true)
	// 		ngap_message.SendRANConfigurationUpdate(amf)
	// 	})
	// 	return
	// }
	// ngap_message.SendRANConfigurationUpdate(amf)
	// metricStatusOk = true
}

func HandleDownlinkRANConfigurationTransfer(message *ngapMessage.DownlinkRANConfigurationTransfer) {
	ngapLog.Infoln("[TNGF] Handle Downlink RAN Configuration Transfer")
	var cause *ie.Cause
	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	metricStatusOk = true
}

func HandleDownlinkRANStatusTransfer(message *ngapMessage.DownlinkRANStatusTransfer) {
	ngapLog.Infoln("[TNGF] Handle Downlink RAN Status Transfer")

	var cause *ie.Cause
	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	metricStatusOk = true
}

func HandleAMFStatusIndication(message *ngapMessage.AMFStatusIndication) {
	ngapLog.Infoln("[TNGF] Handle AMF Status Indication")

	var cause *ie.Cause
	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	metricStatusOk = true
}

func HandleLocationReportingControl(message *ngapMessage.LocationReportingControl) {
	ngapLog.Infoln("[TNGF] Handle Location Reporting Control")

	var cause *ie.Cause
	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	metricStatusOk = true
}

func HandleUETNLAReleaseRequest(message *ngapMessage.UETNLABindingReleaseRequest) {
	ngapLog.Infoln("[TNGF] Handle UE TNLA Release Request")

	var cause *ie.Cause
	metricStatusOk := false
	defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	metricStatusOk = true
}

func HandleOverloadStart(amf *context.TNGFAMF, message *ngapMessage.OverloadStart) {
	ngapLog.Infoln("[TNGF] Handle Overload Start")

	// var aMFOverloadResponse *ngapType.OverloadResponse
	// var aMFTrafficLoadReductionIndication *ngapType.TrafficLoadReductionIndication
	// var overloadStartNSSAIList *ngapType.OverloadStartNSSAIList

	// var cause *ngapType.Cause
	// metricStatusOk := false
	// defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	// if amf == nil {
	// 	ngapLog.Error("AMF Context is nil")
	// 	return
	// }

	// if message == nil {
	// 	ngapLog.Error("NGAP Message is nil")
	// 	return
	// }

	// initiatingMessage := message.InitiatingMessage
	// if initiatingMessage == nil {
	// 	ngapLog.Error("InitiatingMessage is nil")
	// 	return
	// }

	// overloadStart := initiatingMessage.Value.OverloadStart
	// if overloadStart == nil {
	// 	ngapLog.Error("overloadStart is nil")
	// 	return
	// }

	// for _, ie := range overloadStart.ProtocolIEs.List {
	// 	switch ie.Id.Value {
	// 	case ngapType.ProtocolIEIDAMFOverloadResponse:
	// 		ngapLog.Traceln("[NGAP] Decode IE AMFOverloadResponse")
	// 		aMFOverloadResponse = ie.Value.AMFOverloadResponse
	// 	case ngapType.ProtocolIEIDAMFTrafficLoadReductionIndication:
	// 		ngapLog.Traceln("[NGAP] Decode IE AMFTrafficLoadReductionIndication")
	// 		aMFTrafficLoadReductionIndication = ie.Value.AMFTrafficLoadReductionIndication
	// 	case ngapType.ProtocolIEIDOverloadStartNSSAIList:
	// 		ngapLog.Traceln("[NGAP] Decode IE OverloadStartNSSAIList")
	// 		overloadStartNSSAIList = ie.Value.OverloadStartNSSAIList
	// 	}
	// }
	// // TODO: restrict rule about overload action
	// amf.StartOverload(aMFOverloadResponse, aMFTrafficLoadReductionIndication, overloadStartNSSAIList)
	// metricStatusOk = true
}

func HandleOverloadStop(amf *context.TNGFAMF, message *ngapMessage.OverloadStop) {
	ngapLog.Infoln("[TNGF] Handle Overload Stop")

	// var cause *ngapType.Cause
	// metricStatusOk := false
	// defer ngap_metrics.IncrMetricsRcvMsg(ngap_metrics.INITIAL_CONTEXT_SETUP_REQUEST, &metricStatusOk, cause)

	// if amf == nil {
	// 	ngapLog.Error("AMF Context is nil")
	// 	return
	// }
	// // TODO: remove restrict about overload action
	// amf.StopOverload()
	// metricStatusOk = true
}

// buildCriticalityDiagnostics populates the optional fields exposed by the upgraded NGAP IE model.
// Leaving these fields unset would make error responses carry an empty CriticalityDiagnostics IE.
func buildCriticalityDiagnostics(
	procedureCode *int64,
	triggeringMessage *aper.Enumerated,
	procedureCriticality *aper.Enumerated,
	iesCriticalityDiagnostics *ie.CriticalityDiagnosticsIEList) (
	criticalityDiagnostics ie.CriticalityDiagnostics,
) {
	if procedureCode != nil {
		criticalityDiagnostics.ProcedureCode = &ie.ProcedureCode{Value: *procedureCode}
	}
	if triggeringMessage != nil {
		criticalityDiagnostics.TriggeringMessage = &ie.TriggeringMessage{Value: *triggeringMessage}
	}
	if procedureCriticality != nil {
		criticalityDiagnostics.ProcedureCriticality = &ie.Criticality{Value: *procedureCriticality}
	}
	if iesCriticalityDiagnostics != nil {
		criticalityDiagnostics.IEsCriticalityDiagnostics = iesCriticalityDiagnostics
	}

	return criticalityDiagnostics
}

func buildCriticalityDiagnosticsIEItem(ieCriticality aper.Enumerated, ieID int64, typeOfErr aper.Enumerated) (
	item ie.CriticalityDiagnosticsIEItem,
) {
	item = ie.CriticalityDiagnosticsIEItem{
		IECriticality: &ie.Criticality{
			Value: ieCriticality,
		},
		IEID: &ie.ProtocolIEID{
			Value: ieID,
		},
		TypeOfError: &ie.TypeOfError{
			Value: typeOfErr,
		},
	}

	return item
}

func buildCause(choice ie.CauseAlt) *ie.Cause {
	return &ie.Cause{Choice: choice}
}

// temporarily unused function
// nolint
func printAndGetCause(cause *ie.Cause) (present int, value aper.Enumerated) {
	if cause == nil || cause.Choice == nil {
		ngapLog.Error("Cause is nil")
		return
	}
	present = int(cause.Choice.CauseAltIndex())
	switch choice := cause.Choice.(type) {
	case *ie.CauseRadioNetwork:
		value = choice.Value
		ngapLog.Warnf("Cause RadioNetwork[%d]", value)
	case *ie.CauseTransport:
		value = choice.Value
		ngapLog.Warnf("Cause Transport[%d]", value)
	case *ie.CauseProtocol:
		value = choice.Value
		ngapLog.Warnf("Cause Protocol[%d]", value)
	case *ie.CauseNas:
		value = choice.Value
		ngapLog.Warnf("Cause Nas[%d]", value)
	case *ie.CauseMisc:
		value = choice.Value
		ngapLog.Warnf("Cause Misc[%d]", value)
	default:
		ngapLog.Errorf("Invalid Cause group[%d]", present)
	}
	return
}

func printCriticalityDiagnostics(criticalityDiagnostics *ie.CriticalityDiagnostics) {
	if criticalityDiagnostics == nil {
		return
	} else {
		iesCriticalityDiagnostics := criticalityDiagnostics.IEsCriticalityDiagnostics
		if iesCriticalityDiagnostics != nil {
			for index, item := range iesCriticalityDiagnostics.List {
				ngapLog.Warnf("Criticality IE item %d:", index+1)
				if item.IEID == nil || item.IECriticality == nil || item.TypeOfError == nil {
					ngapLog.Error("Criticality diagnostics IE item is incomplete")
					continue
				}
				ngapLog.Warnf("IE ID: %d", item.IEID.Value)

				switch item.IECriticality.Value {
				case ie.CriticalityPresentReject:
					ngapLog.Warn("IE Criticality: Reject")
				case ie.CriticalityPresentIgnore:
					ngapLog.Warn("IE Criticality: Ignore")
				case ie.CriticalityPresentNotify:
					ngapLog.Warn("IE Criticality: Notify")
				}

				switch item.TypeOfError.Value {
				case ie.TypeOfErrorPresentNotUnderstood:
					ngapLog.Warn("Type of error: Not Understood")
				case ie.TypeOfErrorPresentMissing:
					ngapLog.Warn("Type of error: Missing")
				}
			}
		} else {
			ngapLog.Error("IEsCriticalityDiagnostics is nil")
		}
		return
	}
}

// temporarily unused function
// nolint
func getPDUSessionResourceReleaseResponseTransfer() *aper.OctetString {
	data := ie.PDUSessionResourceReleaseResponseTransfer{}
	pd := aper.NewPerBitData(nil)
	err := data.Write(pd)
	if err != nil {
		ngapLog.Errorf("PDUSessionResourceReleaseResponseTransfer encode error: %v", err)
	}
	transfer := aper.OctetString(pd.Bytes())
	return &transfer
}
