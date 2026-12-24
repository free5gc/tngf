package context

import (
	"fmt"

	"github.com/free5gc/tngf/internal/logger"
)

// configAlias resolves a renamed field without silently preferring a different
// value when an operator supplies both spellings. Nil means omitted or null.
func configAlias[T comparable](current, legacy *T, canonical, old string) (T, error) {
	var zero T
	if legacy != nil {
		if current != nil && *current != *legacy {
			return zero, fmt.Errorf("%s conflicts with %s", old, canonical)
		}
		logger.CfgLog.Warnf("%s is deprecated; use %s", old, canonical)
	}
	if current != nil {
		return *current, nil
	}
	if legacy != nil {
		return *legacy, nil
	}
	return zero, nil
}

func (g *GlobalTNGFID) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var raw struct {
		Current *PLMNID `yaml:"plmnId"`
		Legacy  *PLMNID `yaml:"PLMNID"`
		TNGFID  uint32  `yaml:"TNGFID"`
	}
	if err := unmarshal(&raw); err != nil {
		return err
	}
	id, err := configAlias(raw.Current, raw.Legacy, "plmnId", "PLMNID")
	if err != nil {
		return err
	}
	*g = GlobalTNGFID{PLMNID: id, TNGFID: raw.TNGFID}
	return nil
}

func (b *BroadcastPLMNItem) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var raw struct {
		Current *PLMNID            `yaml:"plmnId"`
		Legacy  *PLMNID            `yaml:"PLMNID"`
		Slices  []SliceSupportItem `yaml:"TAISliceSupportList"`
	}
	if err := unmarshal(&raw); err != nil {
		return err
	}
	id, err := configAlias(raw.Current, raw.Legacy, "plmnId", "PLMNID")
	if err != nil {
		return err
	}
	*b = BroadcastPLMNItem{PLMNID: id, TAISliceSupportList: raw.Slices}
	return nil
}

func (p *PLMNID) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var raw struct {
		Mcc       *string `yaml:"mcc"`
		Mnc       *string `yaml:"mnc"`
		LegacyMcc *string `yaml:"MCC"`
		LegacyMnc *string `yaml:"MNC"`
	}
	if err := unmarshal(&raw); err != nil {
		return err
	}
	mcc, err := configAlias(raw.Mcc, raw.LegacyMcc, "mcc", "MCC")
	if err != nil {
		return err
	}
	mnc, err := configAlias(raw.Mnc, raw.LegacyMnc, "mnc", "MNC")
	if err != nil {
		return err
	}
	*p = PLMNID{Mcc: mcc, Mnc: mnc}
	return nil
}

func (s *SNSSAIItem) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var raw struct {
		SST       *string `yaml:"sst"`
		SD        *string `yaml:"sd"`
		LegacySST *string `yaml:"SST"`
		LegacySD  *string `yaml:"SD"`
	}
	if err := unmarshal(&raw); err != nil {
		return err
	}
	sst, err := configAlias(raw.SST, raw.LegacySST, "sst", "SST")
	if err != nil {
		return err
	}
	sd, err := configAlias(raw.SD, raw.LegacySD, "sd", "SD")
	if err != nil {
		return err
	}
	*s = SNSSAIItem{SST: sst, SD: sd}
	return nil
}
