// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

// Runtime proposal не является доказательством: RR owner verifier проверяет
// фактический census и каждую исходную строку, затем сохраняет свою копию.
// RC принимает её только после защищённого повторного сравнения epochs.
type bindingSequenceCoordinate struct {
	Type     string                     `json:"type"`
	ID       string                     `json:"id"`
	Desired  []reconcile.DesiredMember  `json:"desired"`
	Commands []reconcile.BindingCommand `json:"commands"`
}
type bindingSequenceCapture struct {
	parents                      *resourceParentCapture
	binding                      domain.AccessBindingID
	converge                     bool
	coordinates                  []bindingSequenceCoordinate
	rejectionBatchCapable        bool
	rejectionBatchRows           int
	registrationDeltaCapable     bool
	registrationDeltaScoped      bool
	registrationDeltaReady       bool
	registrationDeltaAccount     bool
	registrationDeltaAccounts    []string
	registrationDeltaPublication bool
	verificationDeltaReady       bool
	projectCreationDeltaReady    bool
	inviteConfirmationDeltaReady bool
	projectionDeltaCapable       bool
	projectionDeltaReady         bool
	projectCensus                string
	targetProject                *bindingTargetProject
	targetCatalogChecked         bool
	targetCatalogInstalled       bool
}

func (s *bindingSequenceCapture) captureCarrier(ctx context.Context, store *bindingSnapshotStore) (*bindingInventoryStore, error) {
	for _, kind := range []resourceSourceKind{resourceSourceBinding, resourceSourceBindingSubjects, resourceSourceBindingMembers, resourceSourceBindingLedger} {
		if _, err := s.parents.source.read(ctx, s.parents.tx, resourceSourceKey{kind: kind, typ: "binding", id: string(s.binding)}); err != nil {
			return nil, err
		}
	}
	out := &resourceOutputCapture{bindings: map[string]domain.AccessBinding{}, roles: map[string]domain.Role{}}
	if err := out.captureBindings(ctx, s.parents, map[string]bool{string(s.binding): true}); err != nil {
		return nil, err
	}
	b := out.bindings[string(s.binding)]
	if b.Scope == domain.ScopeProject && b.ResourceType == "project" {
		if err := s.findRejectionBatchCapability(ctx); err != nil {
			return nil, err
		}
		return nil, s.findRegistrationDeltaCapability(ctx, b.Scope)
	}
	if b.Scope == domain.ScopeAccount && b.ResourceType == "account" {
		if err := s.findRegistrationDeltaCapability(ctx, b.Scope); err != nil {
			return nil, err
		}
		return s.findTargetProject(ctx, store, b, out.roles[string(b.RoleID)])
	}
	return nil, nil
}

// The complete same-snapshot member inventory includes all old statuses.
func (s *bindingSequenceCapture) addRetainedMemberTypes(types map[string]bool) error {
	key := resourceSourceKey{kind: resourceSourceBindingMembers, typ: "binding", id: string(s.binding)}
	rows, complete := s.parents.source.entries[key]
	if !complete {
		return kaname.ErrSourceUnconfirmed
	}
	for _, row := range rows {
		var member struct {
			Type string `json:"object_type"`
		}
		if err := json.Unmarshal(row.value, &member); err != nil {
			return err
		}
		types[member.Type] = true
	}
	return nil
}

func (s *bindingSequenceCapture) captureCoordinateSources(ctx context.Context, typ, id string) error {
	_, present, err := s.parents.captureObjectProjection(ctx, typ, id)
	if err != nil {
		return err
	}
	_, err = s.parents.captureObjectAncestors(ctx, typ, id, present)
	return err
}

func (s *bindingSequenceCapture) captureCoordinate(ctx context.Context, typ, id string, input reconcile.CapturedObjectDiff, commands []reconcile.BindingCommand, group *bindingCapturedGroupStore) error {
	if err := s.captureCoordinateSources(ctx, typ, id); err != nil {
		return err
	}
	// captureCarrier already includes this binding's complete members and
	// ledger. The SQL owner rereads both sets and partitions them by coordinate.
	// Only captureGroup consumes object-wide rows across bindings, and it has
	// already captured them in this snapshot. Fetching them for every other
	// coordinate would charge two unused SELECTs and two owner rereads each.
	// Only the closed same-stage adapter can account for the three SELECTs
	// it actually replaced. The independent SQL verifier still rereads all sources.
	reads := 4
	if group != nil {
		if err := group.check(ctx, s, typ, id); err != nil {
			return err
		}
		if !group.membersRead || !group.ledgerRead {
			return kaname.ErrSourceUnconfirmed
		}
		reads = 1 // The unchanged AncestorObjects SELECT still ran.
	}
	if err := s.parents.source.budget.Charge(0, reads); err != nil {
		return err
	}
	return s.recordCoordinate(typ, id, input, commands, len(input.Current)+len(input.Ledger))
}

func (s *bindingSequenceCapture) recordCoordinate(typ, id string, input reconcile.CapturedObjectDiff, commands []reconcile.BindingCommand, readRows int) error {
	if err := s.parents.source.budget.Charge(readRows+len(input.Desired)+len(commands)+1, 0); err != nil {
		return err
	}
	desired := slices.Clone(input.Desired)
	if desired == nil {
		desired = []reconcile.DesiredMember{}
	}
	if commands == nil {
		commands = []reconcile.BindingCommand{}
	}
	s.coordinates = append(s.coordinates, bindingSequenceCoordinate{typ, id, desired, commands})
	return nil
}

// The historical v3 guard groups oversized jsonb with invalid arguments
// (42501). Measure the same representation before entering any compiler.
// Our typed proposal contains strings, integers, booleans and containers.
// jsonb::text can add a space after each separator. Go's compact encoding
// escapes at least as much as jsonb, so small proposals need no round trip.
const bindingCaptureMaxBytes = 64 << 20

func checkBindingCaptureSize(ctx context.Context, tx pgx.Tx, budget *relverdict.AdministrativeReadBudget, payload []byte) error {
	if len(payload) <= bindingCaptureMaxBytes/2 {
		return nil
	}
	if err := chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return err
	}
	var fits bool
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.octet_length($1::jsonb::text) <= $2::integer`,
		payload, bindingCaptureMaxBytes).Scan(&fits); err != nil {
		return err
	}
	if !fits {
		return kaname.ErrSourceReadLimit
	}
	return nil
}

func (s *bindingSequenceCapture) verifySnapshot(ctx context.Context, accounts []string, epochs map[string]json.RawMessage) error {
	sources := make([]resourceProposalSource, 0, len(s.parents.source.entries))
	for key, rows := range s.parents.source.entries {
		item := resourceProposalSource{Kind: key.kind, Type: key.typ, ID: key.id, Projection: key.projection, States: make([]string, 0, len(rows))}
		for _, row := range rows {
			item.States = append(item.States, row.state)
		}
		slices.Sort(item.States)
		sources = append(sources, item)
	}
	// Пустой внутренний census является массивом; SQL null guard остаётся строгим.
	coordinates := s.coordinates
	if coordinates == nil {
		coordinates = []bindingSequenceCoordinate{}
	}
	payload, err := json.Marshal(struct {
		Binding     string                      `json:"binding"`
		Converge    bool                        `json:"converge"`
		Sources     []resourceProposalSource    `json:"sources"`
		Coordinates []bindingSequenceCoordinate `json:"coordinates"`
	}{string(s.binding), s.converge, sources, coordinates})
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(epochs)
	if err != nil {
		return err
	}
	var rows, reads int
	budget := s.parents.source.budget
	if err := checkBindingCaptureSize(ctx, s.parents.tx, budget, payload); err != nil {
		return err
	}
	switch {
	case s.targetProject != nil:
		s.projectCensus = "target_v1"
		if accounts != nil {
			return kaname.ErrSourceUnconfirmed
		}
		// A downgrade must be checked outside this RR snapshot. Let the
		// caller roll it back before querying the current migration ledger.
		err = s.parents.tx.QueryRow(ctx, `SELECT logical_rows,logical_reads
    FROM kaname.authority_binding_stage_capture_target_project_v1($1::jsonb,$2::text[],$3::jsonb,$4,$5)`,
			payload, accounts, encoded, budget.RemainingRows(), budget.RemainingReads()).Scan(&rows, &reads)
	case s.projectionDeltaCapable && accounts == nil:
		err = s.queryOptionalBindingDelta(ctx, s.parents.tx, bindingProjectionCapture, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT logical_rows,logical_reads,delta_ready,projection_ready
    FROM kaname.authority_binding_stage_capture_scoped_delta_v2($1::jsonb,$2::text[],$3::jsonb,$4,$5)`,
				payload, accounts, encoded, budget.RemainingRows(), budget.RemainingReads()).
				Scan(&rows, &reads, &s.registrationDeltaReady, &s.projectionDeltaReady)
		})
	case s.registrationDeltaScoped:
		s.projectCensus = "scoped_v1"
		s.registrationDeltaAccounts = slices.Clone(accounts)
		err = s.queryOptionalBindingDelta(ctx, s.parents.tx, bindingScopedDeltaCapture, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT logical_rows,logical_reads,delta_ready
    FROM kaname.authority_binding_stage_capture_scoped_delta_v1($1::jsonb,$2::text[],$3::jsonb,$4,$5)`,
				payload, accounts, encoded, budget.RemainingRows(), budget.RemainingReads()).Scan(&rows, &reads, &s.registrationDeltaReady)
		})
	case s.registrationDeltaCapable && accounts == nil:
		err = s.queryOptionalBindingDelta(ctx, s.parents.tx, bindingProjectDeltaCapture, func(run pgx.Tx) error {
			return run.QueryRow(ctx, `SELECT logical_rows,logical_reads,delta_ready
    FROM kaname.authority_binding_stage_capture_delta_v1($1::jsonb,$2::text[],$3::jsonb,$4,$5)`,
				payload, accounts, encoded, budget.RemainingRows(), budget.RemainingReads()).Scan(&rows, &reads, &s.registrationDeltaReady)
		})
	default:
		s.projectCensus = "full_v3"
		err = s.parents.tx.QueryRow(ctx, `SELECT logical_rows,logical_reads FROM kaname.authority_binding_stage_sequence_capture_v3($1::jsonb,$2::text[],$3::jsonb,$4,$5)`,
			payload, accounts, encoded, budget.RemainingRows(), budget.RemainingReads()).Scan(&rows, &reads)
	}
	if err != nil {
		return err
	}
	if err = chargeNativePolicyBudget(s.parents.source.budget, rows, reads); err != nil {
		return err
	}
	if s.projectionDeltaReady && (!s.registrationDeltaReady || !s.inviteConfirmationDeltaReady) {
		return kaname.ErrSourceUnconfirmed
	}
	if err = s.markPublicationSnapshot(ctx, encoded); err != nil {
		return err
	}
	// The batch is attested only for a global stage. Account-scoped
	// programs (including local mirror proofs) keep their normal replay.
	if accounts != nil {
		return nil
	}
	return s.captureRejectionBatch(ctx)
}

// The fresh spool uses contiguous one-based identities in capture order.
// Return the SQL owner's command numbers, preserving both original phases.
func (s *bindingSequenceCapture) finalizeCluster(ctx context.Context, tx pgx.Tx) (time.Time, map[int64]bool, error) {
	var at time.Time
	var deferred []int32
	var rows, reads int
	budget := s.parents.source.budget
	if err := tx.QueryRow(ctx, `SELECT decision_at,deferred,logical_rows,logical_reads
        FROM kaname.authority_cluster_binding_finalize_v4($1,$2,$3)`, string(s.binding), budget.RemainingRows(), budget.RemainingReads()).Scan(&at, &deferred, &rows, &reads); err != nil {
		return time.Time{}, nil, err
	}
	blocked := make(map[int64]bool, len(deferred))
	for _, n := range deferred {
		blocked[int64(n)] = true
	}
	return at, blocked, chargeNativePolicyBudget(budget, rows, reads)
}

func (s *bindingSequenceCapture) prepare(ctx context.Context, tx pgx.Tx, id domain.AccessBindingID, accounts []string, epochs []byte) error {
	if s == nil || s.binding != id || s.parents == nil || s.parents.source.conn != tx.Conn() {
		return kaname.ErrSourceUnconfirmed
	}
	budget := s.parents.source.budget
	// prepare_v3 treats fewer than two reads as an invalid envelope. A
	// well-formed attempt with that remainder exhausted its source budget.
	if budget.RemainingReads() < 2 {
		return kaname.ErrSourceReadLimit
	}
	var rows, reads int
	if err := tx.QueryRow(ctx, `SELECT logical_rows,logical_reads FROM kaname.authority_binding_stage_sequence_prepare_v3($1,$2::text[],$3::jsonb,$4,$5)`, string(id), accounts, epochs, budget.RemainingRows(), budget.RemainingReads()).Scan(&rows, &reads); err != nil {
		return err
	}
	return chargeNativePolicyBudget(budget, rows, reads)
}
