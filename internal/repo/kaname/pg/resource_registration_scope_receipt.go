// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"slices"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

// The scope witness counts every stored row, including revoked bindings.
// IDs cover active and pending rows even when their role is withdrawn.
type initialRegistrationBindingCensus struct {
	registration *resourceRegistrationPreparation
	source       *resourceSourceCapture
	scopes       []resourceProposalSource
	named        *resourceProposalSource
	counts       []int
	scopeIDs     []string
	bindings     []initialRegistrationBinding
}

type initialRegistrationScopeReceipt struct {
	Rows           int             `json:"logical_rows"`
	Reads          int             `json:"logical_reads"`
	AbsenceReads   int             `json:"absence_reads"`
	ObjectType     string          `json:"object_type"`
	ObjectID       string          `json:"object_id"`
	Project        string          `json:"project_id"`
	Account        string          `json:"account_id"`
	ScopeCounts    []*int          `json:"scope_counts"`
	ScopeBindings  []string        `json:"scope_binding_ids"`
	NamedCount     *int            `json:"named_count"`
	NamedPredicate json.RawMessage `json:"named_predicate"`
	labelHold      *initialRegistrationLabelHold
}

func (c *initialRegistrationBindingCensus) recheck(ctx context.Context, proposal *resourceDecisionProposal,
	writer *authorityWriteTx, absence *resourceProposalSource, withNamed bool,
) (*initialRegistrationScopeReceipt, error) {
	if c == nil || c.source == nil || !c.source.sealed || c.registration == nil || c.registration.parents == nil ||
		c.registration.parents.source != c.source || proposal == nil || proposal.lifetime != c.source.lifetime ||
		proposal.prepared != writer || !proposal.lifetime.beforeDecision(writer) || absence == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if withNamed && !c.hasNamedWitness() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	protected := len(c.registration.input.InitialAccessLabels) != 0
	if protected && !withNamed {
		return nil, kaname.ErrSourceUnconfirmed
	}
	budget := c.source.budget
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return nil, err
	}
	var proof initialRegistrationScopeReceipt
	if protected {
		// Одна owner-проверка сама получает named receipt, затем удерживает
		// определения и кандидатов Apply из намерения этой транзакции.
		var response struct {
			Named *initialRegistrationScopeReceipt `json:"named"`
			Hold  *initialRegistrationLabelHold    `json:"hold"`
		}
		err := writer.tx.QueryRow(ctx, `SELECT kaname._authority_resource_first_registration_label_hold_v1(
 kaname._authority_resource_capture_index_v2($1::jsonb->'sources',100000),$2::jsonb,$3::jsonb,$4::jsonb,$5,$6)`,
			proposal.payload, absence, c.scopes, c.named, budget.RemainingRows(), budget.RemainingReads()).Scan(&response)
		if err != nil {
			return nil, err
		}
		if response.Named == nil || !response.Hold.matches(len(c.registration.input.InitialAccessLabels)) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		proof = *response.Named
		proof.labelHold = response.Hold
	} else {
		var result pgx.Row
		if withNamed {
			result = writer.tx.QueryRow(ctx, `SELECT kaname._authority_resource_first_registration_named_bindings_v1(
 kaname._authority_resource_capture_index_v2($1::jsonb->'sources',100000),$2::jsonb,$3::jsonb,$4::jsonb,$5,$6)`,
				proposal.payload, absence, c.scopes, c.named, budget.RemainingRows(), budget.RemainingReads())
		} else {
			result = writer.tx.QueryRow(ctx, `SELECT kaname._authority_resource_first_registration_scope_bindings_v1(
 kaname._authority_resource_capture_index_v2($1::jsonb->'sources',100000),$2::jsonb,$3::jsonb,$4,$5)`,
				proposal.payload, absence, c.scopes, budget.RemainingRows(), budget.RemainingReads())
		}
		if err := result.Scan(&proof); err != nil {
			return nil, err
		}
	}
	if !proof.matches(c, withNamed) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	rows, reads := proof.Rows, proof.Reads
	if proof.labelHold != nil {
		rows += proof.labelHold.Rows
		reads += proof.labelHold.Reads
	}
	if err := chargeNativePolicyBudget(budget, rows, reads); err != nil {
		return nil, err
	}
	return &proof, nil
}

func (p *initialRegistrationScopeReceipt) matches(c *initialRegistrationBindingCensus, withNamed bool) bool {
	// The absence helper rereads 13 empty OLD predicates and one project,
	// then checks the producer receipt and pending generation.
	const absenceReads = 13 + 1 + 2
	row := c.registration.row
	if p.ObjectType == "" || p.ObjectID == "" || p.Project == "" || p.Account == "" ||
		p.ObjectType != row.ObjectType || p.ObjectID != row.ObjectID ||
		p.Project != row.ParentProjectID || p.Account != row.ParentAccountID ||
		len(c.counts) != 4 || p.AbsenceReads != absenceReads ||
		len(p.ScopeCounts) != len(c.counts) || p.ScopeBindings == nil || !slices.Equal(p.ScopeBindings, c.scopeIDs) {
		return false
	}
	rows := 2 // The owning project reread and one row charged by the scope helper.
	for i, count := range c.counts {
		if p.ScopeCounts[i] == nil || *p.ScopeCounts[i] != count {
			return false
		}
		rows += count
	}
	reads := absenceReads + 1 + len(c.counts)
	if withNamed {
		if !c.hasNamedWitness() || p.NamedCount == nil || *p.NamedCount != len(c.named.States) || !p.matchesNamedCoordinate(c.named) {
			return false
		}
		rows += *p.NamedCount
		reads += 4
	} else if p.NamedCount != nil || p.NamedPredicate != nil {
		return false
	}
	return p.Rows == rows && p.Reads == reads
}

func (c *initialRegistrationBindingCensus) hasNamedWitness() bool {
	row := c.registration.row
	key := resourceSourceKey{kind: resourceSourceBindingsNamingObject, typ: row.ObjectType, id: row.ObjectID}
	captured, present := c.source.entries[key]
	if !present || c.named == nil || c.named.Kind != key.kind || c.named.Type != key.typ ||
		c.named.ID != key.id || c.named.Projection != "" || c.named.States == nil || len(c.named.States) != len(captured) {
		return false
	}
	for i, row := range captured {
		if c.named.States[i] != row.state {
			return false
		}
	}
	return true
}

func (p *initialRegistrationScopeReceipt) matchesNamedCoordinate(witness *resourceProposalSource) bool {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(p.NamedPredicate, &fields); err != nil || len(fields) != 4 {
		return false
	}
	var kind resourceSourceKind
	var typ, id string
	var projection *string
	return json.Unmarshal(fields["kind"], &kind) == nil && kind == witness.Kind &&
		json.Unmarshal(fields["type"], &typ) == nil && typ == witness.Type &&
		json.Unmarshal(fields["id"], &id) == nil && id == witness.ID &&
		json.Unmarshal(fields["projection"], &projection) == nil && projection != nil && *projection == witness.Projection
}

// Возвращается только стоимость и число кандидатов. Содержимое receipt остаётся
// в закрытой программе PostgreSQL до решения.
type initialRegistrationLabelHold struct {
	Definitions     int  `json:"definitions"`
	Sources         *int `json:"source_count"`
	SourceRows      int  `json:"source_rows"`
	SourceReads     int  `json:"source_reads"`
	ProofRows       int  `json:"proof_rows"`
	ProofReads      *int `json:"proof_reads"`
	CompiledOrigins *int `json:"compiled_origins"`
	Rows            int  `json:"rows"`
	Reads           int  `json:"reads"`
}

func (h *initialRegistrationLabelHold) matches(keys int) bool {
	if h == nil || keys < 1 || keys > 64 || h.Definitions != keys || h.Sources == nil || *h.Sources < 0 || *h.Sources > 4096 ||
		h.ProofReads == nil || h.CompiledOrigins == nil || h.Rows > 100000 || h.Reads > 4096 {
		return false
	}
	sourceCount := *h.Sources
	compiled := *h.CompiledOrigins
	if compiled < sourceCount || compiled > 100000 || compiled > 16384*sourceCount {
		return false
	}
	// Удержание включает актора, ключи, 4 строки на источник и 2 на членство.
	// Сверка авторства включает ключи, элемент квитанции и две физические
	// строки на источник, а также полный результат компиляции его роли.
	sourceMinimum := 1 + keys + 4*sourceCount
	return h.SourceReads == 4 && h.SourceRows >= sourceMinimum && h.SourceRows <= sourceMinimum+2*4096 &&
		(h.SourceRows-sourceMinimum)%2 == 0 && h.ProofRows == keys+3*sourceCount+compiled && *h.ProofReads == 2*sourceCount &&
		h.Rows == 4+6*keys+h.SourceRows+h.ProofRows && h.Reads == 4+3*keys+h.SourceReads+*h.ProofReads
}
