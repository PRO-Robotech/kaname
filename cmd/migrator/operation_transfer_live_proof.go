// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgtype"
)

var errOperationLiveProof = errors.New("live operation transfer requires the same source WAL proof and observations from both distinct standbys")

type operationLiveStandby struct {
	Address   string
	Port      uint16
	StartedAt int64
	Replay    string
}

func validOperationLiveEndpoint(address string, port uint16, startedAt int64) bool {
	_, err := netip.ParseAddr(address)
	return err == nil && port > 0 && startedAt > 0
}

func operationLiveLSN(input string) uint64 {
	high, low, ok := strings.Cut(input, "/")
	if !ok || len(high) > 8 || len(low) > 8 {
		return 0
	}
	hi, hiErr := strconv.ParseUint(high, 16, 32)
	lo, loErr := strconv.ParseUint(low, 16, 32)
	if hiErr != nil || loErr != nil || fmt.Sprintf("%X/%X", hi, lo) != input {
		return 0
	}
	return hi<<32 | lo
}

// The checksums bind observations to an exact receipt and position. Authority
// comes from the owner session and explicit confirmation of the CNPG topology.
func operationLiveProofDigest(kind string, seal pgtype.UUID, receipt *operationTransferReceipt, value any) (string, error) {
	if receipt == nil || !receipt.liveSwitchover || receipt.flushLSN == nil || receipt.sourceObserved.IsZero() {
		return "", errOperationLiveProof
	}
	data, err := json.Marshal([]any{
		"operation-transfer-live/v2", kind, seal.String(), receipt.scope, *receipt.flushLSN, receipt.sourceObserved.UnixMicro(),
		receipt.source.Timeline, receipt.source.Address, receipt.source.Port, receipt.source.StartedAt.UnixMicro(), value,
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

func makeOperationLiveSourceProof(seal pgtype.UUID, receipt *operationTransferReceipt, position string) (string, error) {
	if receipt == nil || receipt.flushLSN == nil {
		return "", errOperationLiveProof
	}
	floor := operationLiveLSN(*receipt.flushLSN)
	if floor == 0 || operationLiveLSN(position) <= floor {
		return "", errOperationTransferWAL
	}
	digest, err := operationLiveProofDigest("source", seal, receipt, position)
	if err != nil {
		return "", err
	}
	return position + "." + digest, nil
}

func validateOperationLiveSourceProof(seal pgtype.UUID, receipt *operationTransferReceipt, proof string) (string, error) {
	position, _, ok := strings.Cut(proof, ".")
	if !ok {
		return "", errOperationLiveProof
	}
	expected, err := makeOperationLiveSourceProof(seal, receipt, position)
	if err != nil {
		return "", err
	}
	if proof != expected {
		return "", errOperationLiveProof
	}
	return position, nil
}

func makeOperationLiveStandbyProof(seal pgtype.UUID, receipt *operationTransferReceipt, sourceProof, boundary string, observed operationLiveStandby) (string, error) {
	if receipt == nil || !validOperationLiveEndpoint(observed.Address, observed.Port, observed.StartedAt) ||
		observed.Address == receipt.source.Address || observed.StartedAt == receipt.source.StartedAt.UnixMicro() ||
		operationLiveLSN(observed.Replay) < operationLiveLSN(boundary) {
		return "", errOperationLiveProof
	}
	data, err := json.Marshal(observed)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(data)
	digest, err := operationLiveProofDigest("standby", seal, receipt, [2]string{sourceProof, payload})
	if err != nil {
		return "", err
	}
	return payload + "." + digest, nil
}

func validateOperationLiveStandbyProof(seal pgtype.UUID, receipt *operationTransferReceipt, sourceProof, boundary, proof string) (operationLiveStandby, error) {
	var observed operationLiveStandby
	payload, _, ok := strings.Cut(proof, ".")
	if !ok || len(proof) > 512 {
		return observed, errOperationLiveProof
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil || json.Unmarshal(data, &observed) != nil {
		return observed, errOperationLiveProof
	}
	expected, err := makeOperationLiveStandbyProof(seal, receipt, sourceProof, boundary, observed)
	if err != nil || expected != proof {
		return observed, errOperationLiveProof
	}
	return observed, nil
}

func (r operationLiveTransferRequest) validateStandbyProofs(state operationTransferState, receipt *operationTransferReceipt) (string, error) {
	boundary, err := validateOperationLiveSourceProof(r.seal, receipt, r.sourceProof)
	if err != nil {
		return "", err
	}
	selected, err := validateOperationLiveStandbyProof(r.seal, receipt, r.sourceProof, boundary, r.selectedProof)
	if err != nil {
		return "", err
	}
	other, err := validateOperationLiveStandbyProof(r.seal, receipt, r.sourceProof, boundary, r.otherProof)
	if err != nil {
		return "", err
	}
	// Promotion keeps the selected standby's running postmaster. A different
	// postmaster, another address or two observations of one standby cannot
	// take its place. The owner separately verifies the stopped source rejoined.
	if selected.Address == other.Address || selected.StartedAt == other.StartedAt ||
		selected.Address != state.live.Address || selected.Port != state.live.Port ||
		selected.StartedAt != state.live.StartedAt.UnixMicro() {
		return "", errOperationLiveProof
	}
	return boundary, nil
}
