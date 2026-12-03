// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/hierarchy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
)

type registrationProgramEffect uint8

const (
	registrationProjectionEffect registrationProgramEffect = 1 << iota
	registrationTopologyEffect
	registrationFactEffect
	registrationPointerEffect
	registrationReceiptEffect
	registrationRetirementEffect
)

// registrationProgramProjection keeps the semantic operands of the signed
// direct compiler. Empty arrays are proved empty predicates. A null or omitted
// array cannot be used to establish effect neutrality.
type registrationProgramProjection struct {
	Mirror   json.RawMessage              `json:"mirror"`
	Binding  json.RawMessage              `json:"binding"`
	Edges    []registrationProgramEdge    `json:"edges"`
	Scopes   []registrationProgramScope   `json:"scopes"`
	Pointers []registrationProgramPointer `json:"pointers"`
	Receipts []registrationProgramReceipt `json:"receipts"`
}

type registrationProgramMirror struct {
	Type         string            `json:"object_type"`
	ID           string            `json:"object_id"`
	Project      string            `json:"parent_project_id"`
	Account      string            `json:"parent_account_id"`
	Labels       map[string]string `json:"labels"`
	AccessLabels map[string]string `json:"access_labels"`
	Version      string            `json:"source_version"`
}

type registrationProgramCoordinate struct {
	Type string `json:"object_type"`
	ID   string `json:"object_id"`
}

type registrationProgramEdge struct {
	registrationProgramCoordinate
	Type  string `json:"parent_type"`
	ID    string `json:"parent_id"`
	Depth int    `json:"depth"`
}

type registrationProgramScope struct {
	registrationProgramCoordinate
	Project string `json:"project_id"`
	Account string `json:"account_id"`
}

type registrationProgramPointer struct {
	registrationProgramCoordinate
	Module      string `json:"module"`
	Relation    string `json:"relation"`
	Subject     string `json:"subject"`
	Active      *bool  `json:"active"`
	Versionless *bool  `json:"versionless"`
}

type registrationProgramFact struct {
	registrationProgramCoordinate
	Relation  string                     `json:"relation"`
	Subject   string                     `json:"subject"`
	Condition *string                    `json:"condition_name"`
	Params    map[string]json.RawMessage `json:"condition_params"`
}

type registrationProgramReceipt struct {
	registrationProgramCoordinate
	Kind         string                  `json:"kind"`
	Module       string                  `json:"module"`
	CatalogType  string                  `json:"catalog_type"`
	Relation     string                  `json:"relation"`
	SubjectType  domain.SubjectType      `json:"subject_type"`
	SubjectID    domain.SubjectID        `json:"subject_id"`
	Condition    string                  `json:"condition_name"`
	Params       string                  `json:"condition_parameters"`
	Scopes       []domain.ContainerScope `json:"scopes"`
	Active       *bool                   `json:"active"`
	Versionless  *bool                   `json:"versionless"`
	Invalidation *string                 `json:"invalidation"`
	Version      string                  `json:"source_version"`
	Receipt      int                     `json:"receipt_version"`
}

type registrationProgramImage struct {
	Table     string          `json:"table"`
	Operation string          `json:"operation"`
	Old       json.RawMessage `json:"old"`
	New       json.RawMessage `json:"new"`
	Required  *bool           `json:"required"`
}

// registrationSemanticProgram is assembled from the ordinary resource
// manifest's held before predicate, direct projection and physical fold.
// Direct values come from the program, including when mirror application
// was refused by source ordering. The input tuple alone cannot classify it.
type registrationSemanticProgram struct {
	Before struct {
		registrationProgramProjection
		Facts       []registrationProgramFact       `json:"facts"`
		Retirements []registrationReceiptRetirement `json:"retirements"`
	} `json:"before"`
	After             registrationProgramProjection  `json:"after"`
	Images            []registrationProgramImage     `json:"images"`
	FoldImages        []registrationProgramImage     `json:"fold_images"`
	WithdrawalCustody *registrationWithdrawalCustody `json:"withdrawal_custody"`
}

// Account-local inheritance is considered only for physical insertion. The
// previous state must be genuinely absent or retain exactly the same scopes.
func (program registrationSemanticProgram) absentGrantDestinationEligible() bool {
	if string(program.Before.Mirror) != "null" || program.Before.Scopes == nil || len(program.After.Scopes) == 0 {
		return false
	}
	if len(program.Before.Scopes) != 0 {
		return maps.Equal(storedRegistrationScopes(program.Before.Scopes), storedRegistrationScopes(program.After.Scopes))
	}
	return string(program.Before.Binding) == "null" && program.Before.Retirements != nil &&
		program.Before.Edges != nil && program.Before.Facts != nil && program.Before.Pointers != nil && program.Before.Receipts != nil &&
		len(program.Before.Edges)+len(program.Before.Facts)+len(program.Before.Pointers)+len(program.Before.Receipts)+len(program.Before.Retirements) == 0
}

// classifyRegistrationProgram proves physical neutrality or names additional
// operands for the held Grant compiler. A bit says a candidate effect changed,
// which can still be a subtraction or be covered by the recipient's OLD rights.
func classifyRegistrationProgram(root domain.ResourceRef, tuple service.RelationTuple, program registrationSemanticProgram) (registrationProgramEffect, error) {
	typ, id, ok := strings.Cut(tuple.Object, ":")
	if !ok || !nativeQuestionToken(typ) || !nativeQuestionToken(id) || root.ID != id ||
		!nativeQuestionToken(tuple.Relation) || tuple.User == "" ||
		program.Images == nil || program.FoldImages == nil || program.Before.Facts == nil {
		return 0, kaname.ErrSourceUnconfirmed
	}
	coordinate := registrationProgramCoordinate{Type: typ, ID: id}
	old, err := normalizeRegistrationProjection(root, coordinate, program.Before.registrationProgramProjection)
	if err != nil {
		return 0, err
	}
	next, err := normalizeRegistrationProjection(root, coordinate, program.After)
	if err != nil {
		return 0, err
	}
	var effects registrationProgramEffect
	if !sameRegistrationMirrorProjection(old.mirror, next.mirror) {
		effects |= registrationProjectionEffect
	}
	if !maps.Equal(old.edges, next.edges) || !maps.Equal(old.scopes, next.scopes) || old.permanent != next.permanent {
		effects |= registrationTopologyEffect
	}
	if !maps.Equal(old.pointers, next.pointers) {
		effects |= registrationPointerEffect
	}
	if !maps.EqualFunc(old.receipts, next.receipts, sameRegistrationReceiptProjection) {
		effects |= registrationReceiptEffect
	}

	beforeFact, afterFact, err := registrationFoldProjection(coordinate, tuple, program.Before.Facts, program.FoldImages)
	if err != nil {
		return 0, err
	}
	if !sameRegistrationProgramFact(beforeFact, afterFact) {
		effects |= registrationFactEffect
	}
	for _, image := range program.Images {
		switch image.Table {
		case "resource_mirror", "resource_parent_edge", "resource_registration_scope", "producer_source_receipt",
			"resource_registration_pointer", "fga_outbox":
			continue
		case "resource_registration_retirement":
		default:
			return 0, kaname.ErrSourceUnconfirmed
		}
		if image.Required == nil || !*image.Required || image.Operation != "DELETE" ||
			!validRegistrationRetirementImage(image, coordinate, tuple) {
			return 0, kaname.ErrSourceUnconfirmed
		}
		// Removing a tombstone can make an old producer eligible again without
		// changing the materialized tuple or its owner's receipt payload.
		effects |= registrationRetirementEffect
	}
	return effects, nil
}

type registrationNormalizedProjection struct {
	mirror    *registrationProgramMirror
	edges     map[int][2]string
	scopes    map[[2]string]bool
	permanent string
	pointers  map[[3]string]bool
	receipts  map[[5]string]registrationProgramReceipt
}

func normalizeRegistrationProjection(root domain.ResourceRef, coordinate registrationProgramCoordinate, p registrationProgramProjection) (registrationNormalizedProjection, error) {
	if len(p.Mirror) == 0 || len(p.Binding) == 0 || p.Edges == nil || p.Scopes == nil || p.Pointers == nil || p.Receipts == nil {
		return registrationNormalizedProjection{}, kaname.ErrSourceUnconfirmed
	}
	out := registrationNormalizedProjection{
		edges: make(map[int][2]string, len(p.Edges)), scopes: make(map[[2]string]bool, len(p.Scopes)),
		pointers: make(map[[3]string]bool, len(p.Pointers)), receipts: make(map[[5]string]registrationProgramReceipt, len(p.Receipts)),
	}
	if json.Unmarshal(p.Mirror, &out.mirror) != nil || (out.mirror != nil &&
		(out.mirror.Type != root.Type || out.mirror.ID != root.ID || out.mirror.Labels == nil ||
			out.mirror.AccessLabels == nil || !registrationProgramTimestampValid(out.mirror.Version))) {
		return registrationNormalizedProjection{}, kaname.ErrSourceUnconfirmed
	}
	var binding *registrationProgramScope
	if json.Unmarshal(p.Binding, &binding) != nil {
		return registrationNormalizedProjection{}, kaname.ErrSourceUnconfirmed
	}
	if binding != nil {
		if binding.registrationProgramCoordinate != coordinate || !nativeQuestionToken(binding.Project) {
			return registrationNormalizedProjection{}, kaname.ErrSourceUnconfirmed
		}
		out.permanent = binding.Project
	}
	for _, edge := range p.Edges {
		if edge.registrationProgramCoordinate != coordinate || edge.Depth < 1 || edge.Depth > hierarchy.MaxStoredParentLinks ||
			!nativeQuestionToken(edge.Type) || !nativeQuestionToken(edge.ID) || out.edges[edge.Depth] != [2]string{} {
			return registrationNormalizedProjection{}, kaname.ErrSourceUnconfirmed
		}
		out.edges[edge.Depth] = [2]string{edge.Type, edge.ID}
	}
	for _, scope := range p.Scopes {
		key := [2]string{scope.Project, scope.Account}
		if scope.registrationProgramCoordinate != coordinate || !nativeQuestionToken(scope.Account) ||
			(scope.Project != "" && !nativeQuestionToken(scope.Project)) || out.scopes[key] {
			return registrationNormalizedProjection{}, kaname.ErrSourceUnconfirmed
		}
		out.scopes[key] = true
	}
	pointerKeys := make(map[[3]string]bool, len(p.Pointers))
	for _, pointer := range p.Pointers {
		key := [3]string{pointer.Module, pointer.Relation, pointer.Subject}
		if pointer.registrationProgramCoordinate != coordinate || !nativeQuestionToken(pointer.Module) ||
			!nativeQuestionToken(pointer.Relation) || pointer.Subject == "" || pointer.Active == nil ||
			pointer.Versionless == nil || pointerKeys[key] {
			return registrationNormalizedProjection{}, kaname.ErrSourceUnconfirmed
		}
		pointerKeys[key] = true
		if *pointer.Active {
			out.pointers[key] = *pointer.Versionless
		}
	}
	receiptKeys := make(map[[5]string]bool, len(p.Receipts))
	for _, receipt := range p.Receipts {
		key := [5]string{receipt.Kind, receipt.Module, receipt.Relation, string(receipt.SubjectType), string(receipt.SubjectID)}
		if receipt.registrationProgramCoordinate != coordinate || receipt.Active == nil || receipt.Versionless == nil ||
			receipt.Invalidation == nil || receiptKeys[key] || !registrationProgramTimestampValid(receipt.Version) {
			return registrationNormalizedProjection{}, kaname.ErrSourceUnconfirmed
		}
		receiptKeys[key] = true
		// The ordinary program owns registration receipts. Other receipt kinds
		// are not interpreted as carrier rights by this compiler.
		if receipt.Kind != domain.RegistrationOwnerReceipt || !*receipt.Active {
			continue
		}
		if !nativeQuestionToken(receipt.Module) || receipt.CatalogType != root.Type || receipt.Relation != "owner" ||
			receipt.Condition != "" || receipt.Params != "" || receipt.Receipt != 1 ||
			*receipt.Invalidation != "" || len(receipt.Scopes) == 0 || (domain.Subject{Type: receipt.SubjectType, ID: receipt.SubjectID}).Validate() != nil {
			return registrationNormalizedProjection{}, kaname.ErrSourceUnconfirmed
		}
		if registrationReceiptVersionEligible(out.mirror, receipt) {
			out.receipts[key] = receipt
		}
	}
	return out, nil
}

func registrationProgramTimestampValid(value string) bool {
	if value == "-infinity" || value == "infinity" {
		return true
	}
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil
}

func registrationReceiptVersionEligible(mirror *registrationProgramMirror, receipt registrationProgramReceipt) bool {
	if mirror == nil {
		return false
	}
	if *receipt.Versionless {
		return true
	}
	version, err := time.Parse(time.RFC3339Nano, receipt.Version)
	if err != nil {
		return false
	}
	if mirror.Version == "infinity" {
		return true
	}
	mirrorVersion, err := time.Parse(time.RFC3339Nano, mirror.Version)
	return err == nil && !mirrorVersion.Before(version)
}

func sameRegistrationMirrorProjection(old, next *registrationProgramMirror) bool {
	if old == nil || next == nil {
		return old == next
	}
	return old.Type == next.Type && old.ID == next.ID && old.Project == next.Project && old.Account == next.Account &&
		maps.Equal(old.Labels, next.Labels) && maps.Equal(old.AccessLabels, next.AccessLabels)
}

func sameRegistrationReceiptProjection(old, next registrationProgramReceipt) bool {
	scopeOrder := func(a, b domain.ContainerScope) int {
		if order := strings.Compare(a.ProjectID, b.ProjectID); order != 0 {
			return order
		}
		return strings.Compare(a.AccountID, b.AccountID)
	}
	a, b := slices.Clone(old.Scopes), slices.Clone(next.Scopes)
	slices.SortFunc(a, scopeOrder)
	slices.SortFunc(b, scopeOrder)
	return *old.Versionless == *next.Versionless && slices.Equal(a, b)
}

func registrationFoldProjection(coordinate registrationProgramCoordinate, tuple service.RelationTuple, facts []registrationProgramFact,
	images []registrationProgramImage) (*registrationProgramFact, *registrationProgramFact, error) {
	var old *registrationProgramFact
	for i := range facts {
		fact := &facts[i]
		if fact.registrationProgramCoordinate != coordinate {
			return nil, nil, kaname.ErrSourceUnconfirmed
		}
		if fact.Relation != tuple.Relation || fact.Subject != tuple.User {
			continue
		}
		if old != nil || fact.Condition == nil || fact.Params == nil {
			return nil, nil, kaname.ErrSourceUnconfirmed
		}
		old = fact
	}
	next := old
	applied := false
	for _, image := range images {
		if image.Table != "relation_fact" || image.Required == nil {
			return nil, nil, kaname.ErrSourceUnconfirmed
		}
		if !*image.Required {
			continue
		}
		var prior, subsequent *registrationProgramFact
		if applied || json.Unmarshal(image.Old, &prior) != nil || json.Unmarshal(image.New, &subsequent) != nil ||
			!sameRegistrationProgramFact(next, prior) || subsequent == nil ||
			subsequent.registrationProgramCoordinate != coordinate || subsequent.Relation != tuple.Relation ||
			subsequent.Subject != tuple.User || subsequent.Condition == nil || subsequent.Params == nil {
			return nil, nil, kaname.ErrSourceUnconfirmed
		}
		switch image.Operation {
		case "INSERT":
			if prior != nil {
				return nil, nil, kaname.ErrSourceUnconfirmed
			}
		case "UPDATE":
			if prior == nil {
				return nil, nil, kaname.ErrSourceUnconfirmed
			}
		default:
			return nil, nil, kaname.ErrSourceUnconfirmed
		}
		next, applied = subsequent, true
	}
	return old, next, nil
}

func sameRegistrationProgramFact(old, next *registrationProgramFact) bool {
	if old == nil || next == nil {
		return old == next
	}
	return old.registrationProgramCoordinate == next.registrationProgramCoordinate &&
		old.Relation == next.Relation && old.Subject == next.Subject && old.Condition != nil && next.Condition != nil &&
		*old.Condition == *next.Condition && maps.EqualFunc(old.Params, next.Params, slices.Equal)
}

func validRegistrationRetirementImage(image registrationProgramImage, coordinate registrationProgramCoordinate, tuple service.RelationTuple) bool {
	var old struct {
		registrationProgramCoordinate
		Relation string `json:"relation"`
		Subject  string `json:"subject"`
	}
	return json.Unmarshal(image.Old, &old) == nil && old.registrationProgramCoordinate == coordinate &&
		old.Relation == tuple.Relation && old.Subject == tuple.User && string(image.New) == "null"
}
