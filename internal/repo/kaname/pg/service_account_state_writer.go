// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	sarepo "github.com/PRO-Robotech/kaname/internal/repo/kaname/service_account"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// ServiceAccountStateWriters — отдельные prepared Enable/Disable.
// UPDATE состояния и cutoff/audit сохраняются в одной транзакции UC.
type ServiceAccountStateWriters struct{ policy *GrantPolicyWriters }

func NewServiceAccountStateWriters(ctx context.Context, repo *Repository, bundle *granteffect.Bundle) (*ServiceAccountStateWriters, error) {
	if repo == nil || !repo.fullContractMatches(bundle) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if err := repo.ValidateFullAuthorityBundle(ctx, bundle); err != nil {
		return nil, err
	}
	policy, err := NewGrantPolicyWriters(ctx, repo, bundle)
	if err != nil {
		return nil, err
	}
	return &ServiceAccountStateWriters{policy: policy}, nil
}

// WithInstalledServiceAccountState подключает Enable/Disable к уже проверенному
// Gen1 handoff. Старый v4 с теми же сигнатурами принимал только FULL decision.
func (p *MetadataMutationWriters) WithInstalledServiceAccountState(ctx context.Context) (*ServiceAccountStateWriters, error) {
	if p == nil || p.policy == nil || p.policy.repo == nil || p.policy.repo.fullContract != nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	const query = `WITH expected(signature,digest,exported) AS (VALUES
 ('kaname.authority_sa_state_preflight_v4(text,boolean,text)','6fbed0052196e4ad096c6047b1e018633760ea80f9edd7c722fb00b7b60900dd',true),
 ('kaname._authority_sa_state_preflight_body_v4(text,boolean,text)','bd3427b30ee46ce240a56790d5e5e9b1f2d112389b16854634851639d92e276a',false),
 ('kaname.authority_sa_state_restore_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','70490e649c2ad8c7338c72e46964f0bb9108926c25612e6ac36247983aac5426',true)
)
SELECT kaname.authority_metadata_staged_ready_v1($1,$2,$3)
 AND (SELECT count(*)=3 FROM expected e JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(e.signature)
      WHERE pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=e.digest
        AND pg_catalog.has_function_privilege(session_user,p.oid,'EXECUTE')=e.exported)`
	id := p.policy.bundle.Identity()
	var ready bool
	if err := p.policy.repo.master.QueryRow(ctx, query, id.ModelID, id.CatalogID, id.ProjectorVersion).Scan(&ready); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	if !ready {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	return &ServiceAccountStateWriters{policy: p.policy}, nil
}

func (p *ServiceAccountStateWriters) ServiceAccountStateWriter(ctx context.Context, id domain.ServiceAccountID, enabled bool, actor domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	return p.open(ctx, serviceAccountStateMutation{id: string(id), enabled: enabled}, actor)
}

type serviceAccountStateMutation struct {
	id      string
	enabled bool
}
type serviceAccountStateStage struct {
	account      domain.AccountID
	request      serviceAccountStateMutation
	xmin         string
	auditID      domain.AuditEventID
	old          json.RawMessage
	clusterGrant *serviceAccountStateClusterGrant
	restore      *serviceAccountRestoreSnapshot
	plan         *policyPlan
}

// A non-nil witness includes a proven absence. It is only loaded when
// the operation will actually enable a disabled service account.
type serviceAccountStateClusterGrant struct {
	row          json.RawMessage
	id           string
	present      bool
	grantedUntil pgtype.Timestamptz
}

func readServiceAccountStateClusterGrant(ctx context.Context, tx pgx.Tx, id string) (*serviceAccountStateClusterGrant, error) {
	return readRestoreClusterGrant(ctx, tx, domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(id)})
}

func readRestoreClusterGrant(ctx context.Context, tx pgx.Tx, target domain.Subject) (*serviceAccountStateClusterGrant, error) {
	witness := &serviceAccountStateClusterGrant{}
	err := tx.QueryRow(ctx, `SELECT
	 CASE WHEN g.id IS NULL THEN 'null'::jsonb ELSE jsonb_build_array(g.id,g.xmin::text,g.ctid::text,g.granted_until) END,
	 coalesce(g.id,''),g.id IS NOT NULL,g.granted_until
	 FROM (VALUES (1)) AS anchor(unit)
	 LEFT JOIN ONLY kaname.cluster_admin_grants g
	  ON g.cluster_id=$2 AND g.subject_type=$3 AND g.subject_id=$1`, target.ID, domain.ClusterSingletonID, target.Type).
		Scan(&witness.row, &witness.id, &witness.present, &witness.grantedUntil)
	if err != nil {
		return nil, err
	}
	return witness, nil
}

func (w *serviceAccountStateClusterGrant) restoresAdmin(at time.Time) bool {
	if w == nil || !w.present {
		return false
	}
	until := w.grantedUntil
	return !until.Valid || until.InfinityModifier == pgtype.Infinity ||
		(until.InfinityModifier == pgtype.Finite && until.Time.After(at))
}

func (p *ServiceAccountStateWriters) stage(ctx context.Context, tx pgx.Tx, request serviceAccountStateMutation, actor domain.Subject) (*serviceAccountStateStage, error) {
	// OLD читается до fences; состояние и provenance повторно проверяются после ожиданий.
	s := &serviceAccountStateStage{request: request, auditID: domain.AuditEventID(newAuditEventID())}
	if err := tx.QueryRow(ctx, `SELECT xmin::text,to_jsonb(o) FROM kaname.service_accounts o WHERE id=$1`, request.id).Scan(&s.xmin, &s.old); err != nil {
		return nil, err
	}
	var old struct {
		Account     domain.AccountID   `json:"account_id"`
		Name        string             `json:"name"`
		Owner       string             `json:"owner_user_id"`
		CreatorType domain.SubjectType `json:"created_by_type"`
		CreatorID   domain.SubjectID   `json:"created_by_id"`
		Enabled     bool               `json:"enabled"`
	}
	if err := json.Unmarshal(s.old, &old); err != nil {
		return nil, err
	}
	s.account = old.Account
	questions := newNativePolicyQuestions()
	if err := questions.add(actor, "v_update", "iam_service_account", request.id); err != nil {
		return nil, err
	}
	in := policyWriteRequest{actor: actor, kind: kaname.AuthorityResource,
		owners: []kaname.AuthorityOwnerRef{{Kind: "service_account", ID: request.id}}, nativeQuestions: questions, consumedReads: 1}
	reads := 1
	var budgets []*relverdict.AdministrativeReadBudget
	if request.enabled && !old.Enabled {
		// A standing native fact can be present in any account and need
		// not have a binding ledger or typed registration receipt.
		in.global = true
		var err error
		s.clusterGrant, err = readServiceAccountStateClusterGrant(ctx, tx, request.id)
		if err != nil {
			return nil, err
		}
		in.consumedReads++
		reads++
		if s.clusterGrant.present {
			if err := questions.scopeAdmin(actor, domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}); err != nil {
				return nil, err
			}
		}
		budget := &relverdict.AdministrativeReadBudget{}
		if err := chargeNativePolicyBudget(budget, reads, 0); err != nil {
			return nil, err
		}
		s.restore, err = discoverServiceAccountRestore(ctx, tx, request.id, actor, p.policy.bundle, questions, budget)
		if err != nil {
			return nil, err
		}
		in.serviceRestore = s.restore
		budgets = append(budgets, budget)
	}
	// Прямой UPDATE меняет epoch целевого субъекта и неизменного создателя.
	in.mutationSubjects = []domain.Subject{{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(request.id)}}
	if old.CreatorID != "" {
		in.mutationSubjects = append(in.mutationSubjects, domain.Subject{Type: old.CreatorType, ID: old.CreatorID})
	}
	var err error
	s.plan, err = p.policy.discoverPolicyPlanWithRows(ctx, tx, in, reads, budgets...)
	if err != nil {
		return nil, err
	}
	return s, nil
}
func (p *ServiceAccountStateWriters) open(ctx context.Context, request serviceAccountStateMutation, actor domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	if p == nil || p.policy == nil || p.policy.repo == nil || !nativeQuestionToken(request.id) || actor.Validate() != nil {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	repo := p.policy.repo
	purpose := "decision"
	if repo.fullContract == nil {
		purpose = "participant"
	}
	conn, err := repo.master.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	transferred := false
	defer func() {
		if !transferred {
			conn.Release()
		}
	}()
	// Повторяется только подготовка до возврата writer: новый RR stage и новый RC.
	// Тело UC и Commit остаются у вызывающего и здесь не повторяются.
	var last error
	for attempt := 0; attempt < authorityEntryLimit(ctx); attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		snapshot, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			return nil, err
		}
		stage, err := p.stage(ctx, snapshot, request, actor)
		if cleanup := policyRollback(ctx, snapshot); cleanup != nil {
			return nil, errors.Join(err, cleanup)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			if !preparedSingleEntry(ctx) && policyRetry(err) {
				last = err
				continue
			}
			return nil, err
		}
		intent := stage.plan.intent(p.policy.bundle)
		if err = validateAuthorityIntent(intent); err != nil {
			return nil, err
		}
		owners, err := json.Marshal(intent.Owners)
		if err != nil {
			return nil, err
		}
		tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			return nil, err
		}
		w, err := repo.enterAuthority(ctx, tx, intent, owners, intent.Plan.Mode, intent.Plan.Accounts, false, purpose, stage.plan)
		if err == nil {
			err = p.policy.protectPolicyPlan(ctx, w, stage.plan)
		}
		// Сначала fences, затем SA row → minted RX → cutoff key → cutoff row и audit/epoch waits.
		var xmin string
		var current json.RawMessage
		if err == nil {
			err = chargeNativePolicyBudget(stage.plan.nativeBudget, 5, 25)
		}
		if err == nil {
			err = tx.QueryRow(ctx, `SELECT row_xmin,row_value FROM kaname.authority_sa_state_preflight_v4($1,$2,$3)`, request.id, request.enabled, string(stage.auditID)).Scan(&xmin, &current)
		}
		if err == nil && (xmin != stage.xmin || string(current) != string(stage.old)) {
			err = kaname.ErrAuthorityClassificationChanged
		}
		// The first protectPolicyPlan holds the target service account policy
		// epoch, including any grant/revoke of its canonical cluster admin row.
		if err == nil && stage.clusterGrant != nil {
			err = chargeNativePolicyBudget(stage.plan.nativeBudget, 1, 1)
			if err == nil {
				var currentGrant *serviceAccountStateClusterGrant
				currentGrant, err = readServiceAccountStateClusterGrant(ctx, tx, request.id)
				if err == nil && string(currentGrant.row) != string(stage.clusterGrant.row) {
					err = kaname.ErrAuthorityClassificationChanged
				}
			}
		}
		if err == nil && stage.restore != nil {
			err = stage.restore.recheck(ctx, w, p.policy.bundle, stage.plan.nativeBudget)
		}
		// До тела UC бизнес-строки не менялись. После последнего ожидания
		// повторно проверяем generation, обновляем часы и решаем право по OLD.
		if err == nil {
			err = p.policy.protectPolicyPlan(ctx, w, stage.plan)
		}
		if err == nil {
			_, err = tx.Exec(ctx, `SELECT kaname.authority_scalar_sequence_finalize_v3()`)
		}
		if err == nil {
			err = w.requireActiveEffect(ctx, stage.account, stage.plan.nativeBudget)
		}
		if err == nil {
			// Bind the method and all restored grants to the same locked
			// pre-image. A successful self-disable changes that image.
			w.startAuthorityWindow(actor)
			semantic := newSemanticAuthorityWriter(w, p.policy.bundle)
			var allowed bool
			allowed, err = semantic.SemanticRelationChecker().Check(ctx, subjectPolicyKey(actor), "v_update", "iam_service_account"+":"+request.id)
			if err == nil && !allowed {
				err = iamerr.Wrapf(iamerr.ErrPermissionDenied, "Service account state authority denied")
			}
			// The direct grant path delegates the fixed system_admin tier only
			// from an actor with proven cluster authority (GrantAdmin).
			if err == nil && stage.clusterGrant.restoresAdmin(w.fence.decisionAt) {
				err = grantpolicy.RequireScopeAdministration(ctx, semantic, actor,
					domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID})
			}
			if err == nil && stage.restore != nil {
				err = stage.restore.materialized.validate(ctx, w, p.policy.bundle, stage.plan.nativeBudget)
				if err == nil {
					err = stage.restore.validateStandingFacts(ctx, w, stage.clusterGrant.restoresAdmin(w.fence.decisionAt), stage.plan.nativeBudget)
				}
				if err == nil {
					err = stage.restore.verifyProjections(ctx, semantic)
				}
				if err == nil {
					reader := newServiceAccountRestoreApplyReader(semantic, stage.plan, stage.restore, serviceAccountRestoreApplySQL)
					err = grantpolicy.RequireServiceAccountRestoreGrant(ctx, reader, actor, stage.restore.target,
						stage.restore.population.Bindings, stage.restore.owned, granteffect.NewProofBudget())
				}
				if err == nil {
					err = stage.restore.delegated.authorize(ctx, semantic, actor)
				}
				if errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
					err = iamerr.Wrapf(iamerr.ErrPermissionDenied, "Service account grant restoration denied")
				}
			}
			if err == nil {
				err = w.commandWindow.seal(w, actor)
			}
			if err == nil {
				err = ctx.Err()
			}
			if err == nil {
				w.tx = &policyLeaseTx{Tx: tx, conn: conn}
				transferred = true
				return &serviceAccountStateWriteTx{metadataWriteTx: &metadataWriteTx{semanticAuthorityWriteTx: semantic, auditID: stage.auditID}, request: request}, nil
			}
		}
		if cleanup := policyRollback(ctx, tx); cleanup != nil {
			return nil, errors.Join(err, cleanup)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if preparedSingleEntry(ctx) || !policyRetry(err) {
			return nil, err
		}
		last = err
	}
	return nil, iamerr.Wrapf(iamerr.ErrAborted, "%w", serviceAccountStateConflict{cause: last})
}

// Причина доступна внутренней диагностике, но её текст не выходит в публичный отказ.
type serviceAccountStateConflict struct{ cause error }

func (e serviceAccountStateConflict) Error() string { return iamerr.SerializationConflictSyncText }
func (e serviceAccountStateConflict) Unwrap() error { return e.cause }

var _ kaname.ServiceAccountStateWriterFactory = (*ServiceAccountStateWriters)(nil)

// Порт не позволяет подменить подготовленный id/состояние или повторить body.
type serviceAccountStateWriteTx struct {
	*metadataWriteTx
	request serviceAccountStateMutation
	used    bool
}

func (w *serviceAccountStateWriteTx) ServiceAccountsW() sarepo.WriterIface {
	return &serviceAccountStateBody{w: w}
}

type serviceAccountStateBody struct{ w *serviceAccountStateWriteTx }

func (b *serviceAccountStateBody) SetEnabled(ctx context.Context, id domain.ServiceAccountID, enabled bool) (domain.ServiceAccount, error) {
	if b.w.used || string(id) != b.w.request.id || enabled != b.w.request.enabled {
		return domain.ServiceAccount{}, kaname.ErrInvalidAuthorityFencePlan
	}
	b.w.used = true
	return b.w.metadataWriteTx.ServiceAccountsW().SetEnabled(ctx, id, enabled)
}
func (b *serviceAccountStateBody) Insert(context.Context, domain.ServiceAccount) (domain.ServiceAccount, error) {
	return domain.ServiceAccount{}, kaname.ErrInvalidAuthorityFencePlan
}
func (b *serviceAccountStateBody) Update(context.Context, domain.ServiceAccount, []string) (domain.ServiceAccount, error) {
	return domain.ServiceAccount{}, kaname.ErrInvalidAuthorityFencePlan
}
func (b *serviceAccountStateBody) Delete(context.Context, domain.ServiceAccountID) error {
	return kaname.ErrInvalidAuthorityFencePlan
}
