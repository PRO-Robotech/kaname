// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type registrationProducerCohortPhase struct {
	Op      string   `json:"op"`
	Count   *int     `json:"count,omitempty"`
	Offset  *int     `json:"offset,omitempty"`
	Entries [][2]any `json:"entries,omitempty"`
}

const maxRegistrationCohortRequestBytes = 1 << 20

// The owner derives cardinality independently before accepting exact pages.
// Both sides retain only the previous digest and the current page during RC.
func (i *initialRegistrationIssuerCapture) recheckProducerCohort(ctx context.Context, proposal *resourceDecisionProposal, writer *authorityWriteTx, header initialRegistrationIssuerCost, expected initialRegistrationIssuerExpected, keys []string) error {
	count := i.receiptCount
	locks, epochs := header.Relations+header.Advisory, 6*len(keys)
	pages := (count + kaname.MaxCanonicalSourcePage - 1) / kaname.MaxCanonicalSourcePage
	startRows, startReads := 36+locks+epochs+count, 22+locks
	finishRows, finishReads := 27+locks+epochs, 21+locks
	budget := i.nativeBudget
	if startRows+24*pages+6*count+finishRows > budget.RemainingRows() ||
		startReads+17*pages+finishReads > budget.RemainingReads() {
		return kaname.ErrSourceReadLimit
	}

	digest := registrationCohortDigest([]byte("registration-producer-cohort-v1"))
	call := func(phase registrationProducerCohortPhase, seen, rows, reads int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		args := struct {
			*initialRegistrationIssuerExpected
			Cohort registrationProducerCohortPhase `json:"producer_cohort"`
		}{Cohort: phase}
		var issuerKeys []string
		var issuerEpochs json.RawMessage
		start := phase.Op == "start"
		if start {
			args.initialRegistrationIssuerExpected = &expected
			issuerKeys, issuerEpochs = keys, i.epochs
		}
		encoded, err := json.Marshal(args)
		if err != nil {
			return err
		}
		if len(encoded) > maxRegistrationCohortRequestBytes {
			return kaname.ErrSourceReadLimit
		}
		// Start stores the whole remaining allowance on the owner side. The
		// per-call budget in Go and the private SQL cursor each spend actual cost.
		remainingRows, remainingReads := budget.RemainingRows(), budget.RemainingReads()
		if err := chargeNativePolicyBudget(budget, rows, reads); err != nil {
			return err
		}
		var receipt struct {
			initialRegistrationIssuerCost
			Op     string `json:"op"`
			Count  *int   `json:"count"`
			Seen   *int   `json:"seen"`
			Digest string `json:"digest"`
		}
		if err := writer.tx.QueryRow(ctx, registrationIssuerQuery, proposal.intent, encoded, issuerKeys, issuerEpochs,
			remainingRows, remainingReads).Scan(&receipt); err != nil {
			return registrationIssuerSQLFailure(err)
		}
		if receipt.Op != phase.Op || receipt.Count == nil || *receipt.Count != count || receipt.Seen == nil ||
			*receipt.Seen != seen || receipt.Digest != digest || receipt.Relations != header.Relations ||
			receipt.Advisory != header.Advisory || receipt.Rows != rows || receipt.Reads != reads ||
			(start && (receipt.Equal == nil || !*receipt.Equal)) || (!start && receipt.Equal != nil) {
			return kaname.ErrSourceUnconfirmed
		}
		return nil
	}
	if err := call(registrationProducerCohortPhase{Op: "start", Count: &count}, 0, startRows, startReads); err != nil {
		return err
	}
	offset := 0
	for page := range slices.Chunk(i.producers.receipts, kaname.MaxCanonicalSourcePage) {
		entries := make([][2]any, len(page))
		pageDigests := make([]byte, 0, len(page)*sha256.Size*2)
		remainingBytes := maxRegistrationCohortRequestBytes
		for j, row := range page {
			remainingBytes -= len(row.state)
			for _, part := range row.key {
				remainingBytes -= len(part)
			}
			if remainingBytes < 0 {
				return kaname.ErrSourceReadLimit
			}
			entries[j] = [2]any{row.key, json.RawMessage(row.state)}
			sum := sha256.Sum256([]byte(row.state))
			pageDigests = hex.AppendEncode(pageDigests, sum[:])
		}
		digest = registrationCohortDigest([]byte(digest + registrationCohortDigest(pageDigests)))
		next := offset + len(page)
		if err := call(registrationProducerCohortPhase{Op: "page", Offset: &offset, Entries: entries}, next, 24+6*len(page), 17); err != nil {
			return err
		}
		offset = next
	}
	if err := call(registrationProducerCohortPhase{Op: "finish", Offset: &offset}, count, finishRows, finishReads); err != nil {
		return err
	}
	return ctx.Err()
}

func registrationCohortDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
