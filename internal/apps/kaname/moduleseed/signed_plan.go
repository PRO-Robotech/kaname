// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package moduleseed

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/manifest"
)

const signedEffectDomain = "kaname/module-seed/effect/v1\x00"

// SignedPlan holds the ordered writes and document identity for one delivered
// module. The owner approval and executor can compare the same representation.
// Its payload is immutable and only the compiler can populate it.
type SignedPlan struct {
	report         Report
	documentDigest string
	rawDigest      string
	effectDigest   string
	actions        []byte
}

func (p *SignedPlan) Module() string         { return p.report.Module }
func (p *SignedPlan) DocumentDigest() string { return p.documentDigest }
func (p *SignedPlan) RawDigest() string      { return p.rawDigest }
func (p *SignedPlan) EffectDigest() string   { return p.effectDigest }

// Report returns the declaration counts. The executor records written counts.
func (p *SignedPlan) Report() Report { return p.report }

// ActionsJSON returns the ordered array accepted by the signed executor. The
// caller owns the returned bytes. A grant action represents a single subject.
func (p *SignedPlan) ActionsJSON() []byte { return slices.Clone(p.actions) }

// CompileSignedPlan uses the parsed manifest and exact bytes paired by the
// delivery loader. Pass the selected document directly from that loader, with
// neither representation mutated. The canonical and raw identities are kept
// separately from the effect digest so a document edit can require approval
// even when its seed actions are unchanged.
//
// An absent seed yields no plan. A declared empty seed yields a plan with an
// empty action array. The caller selects the applied delivery and applies the
// image-owned seed before handing the delivered plans to the executor.
func CompileSignedPlan(ctx context.Context, doc manifest.DeliveredDocument) (*SignedPlan, error) {
	m := doc.Manifest
	if m == nil || m.Digest() == "" || len(doc.Bytes) == 0 {
		return nil, errors.New("moduleseed: signed plan needs a loaded manifest and its original bytes")
	}
	if m.Seed == nil {
		return nil, nil
	}

	recorder := &signedPlanRecorder{actions: make([]signedAction, 0)}
	report, err := NewApplier(recorder).applyOne(ctx, m)
	if err != nil {
		return nil, fmt.Errorf("module %s: %w", m.Module, err)
	}
	actions, err := json.Marshal(recorder.actions)
	if err != nil {
		return nil, fmt.Errorf("module %s: encode seed actions: %w", m.Module, err)
	}
	return &SignedPlan{
		report:         report,
		documentDigest: m.Digest(),
		rawDigest:      fmt.Sprintf("sha256:%x", sha256.Sum256(doc.Bytes)),
		effectDigest:   signedEffectDigest(m.Module, actions),
		actions:        actions,
	}, nil
}

// The digest includes the version, module and the ordered wire payload. A
// change to the payload encoding or the meaning of an action needs a new domain.
func signedEffectDigest(module string, actions []byte) string {
	h := sha256.New()
	_, _ = io.WriteString(h, signedEffectDomain)
	_, _ = io.WriteString(h, module)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(actions)
	return fmt.Sprintf("sha256:%x", h.Sum(nil))
}

type signedAction interface{ seedAction() }

type actionKind struct {
	Kind string `json:"kind"`
}

func (actionKind) seedAction() {}

type upsertAction struct {
	actionKind
	Account     string `json:"account"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type joinAction struct {
	actionKind
	SAAccount    string `json:"sa_account"`
	SAName       string `json:"sa_name"`
	GroupAccount string `json:"group_account"`
	GroupName    string `json:"group_name"`
}

type grantCoordinates struct {
	actionKind
	SubjectKind    string `json:"subject_kind"`
	SubjectAccount string `json:"subject_account"`
	SubjectName    string `json:"subject_name"`
	ScopeKind      string `json:"scope_kind"`
	ScopeID        string `json:"scope_id"`
}

type grantRoleAction struct {
	grantCoordinates
	RoleID string `json:"role_id"`
}

type grantRelationAction struct {
	grantCoordinates
	GrantedRelation string `json:"granted_relation"`
}

// The recorder uses the same validation and emission as the ordinary writer.
// Each method captures a write and reports zero changed database rows.
type signedPlanRecorder struct {
	actions []signedAction
}

func (r *signedPlanRecorder) RunInWriteTx(ctx context.Context, fn func(context.Context, Writer) error) error {
	return fn(ctx, r)
}

func (r *signedPlanRecorder) UpsertServiceAccount(_ context.Context, account, name, description string) (bool, error) {
	r.actions = append(r.actions, upsertAction{
		actionKind: actionKind{Kind: "upsert_service_account"}, Account: account, Name: name, Description: description,
	})
	return false, nil
}

func (r *signedPlanRecorder) UpsertGroup(_ context.Context, account, name, description string) (bool, error) {
	r.actions = append(r.actions, upsertAction{
		actionKind: actionKind{Kind: "upsert_group"}, Account: account, Name: name, Description: description,
	})
	return false, nil
}

func (r *signedPlanRecorder) JoinGroup(_ context.Context, saAccount, saName, groupAccount, groupName string) (bool, error) {
	r.actions = append(r.actions, joinAction{
		actionKind: actionKind{Kind: "join_group"}, SAAccount: saAccount, SAName: saName,
		GroupAccount: groupAccount, GroupName: groupName,
	})
	return false, nil
}

func (r *signedPlanRecorder) GrantRole(_ context.Context, subject Subject, roleID, scopeKind, scopeID string) (bool, error) {
	r.actions = append(r.actions, grantRoleAction{
		grantCoordinates: grantCoordinates{
			actionKind: actionKind{Kind: "grant_role"}, SubjectKind: subject.Kind, SubjectAccount: subject.Account,
			SubjectName: subject.Name, ScopeKind: scopeKind, ScopeID: scopeID,
		},
		RoleID: roleID,
	})
	return false, nil
}

func (r *signedPlanRecorder) GrantRelation(_ context.Context, subject Subject, relation, scopeKind, scopeID string) (bool, error) {
	r.actions = append(r.actions, grantRelationAction{
		grantCoordinates: grantCoordinates{
			actionKind: actionKind{Kind: "grant_relation"}, SubjectKind: subject.Kind, SubjectAccount: subject.Account,
			SubjectName: subject.Name, ScopeKind: scopeKind, ScopeID: scopeID,
		},
		GrantedRelation: relation,
	})
	return false, nil
}
