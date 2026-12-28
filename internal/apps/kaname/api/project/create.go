// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package project

// create.go — CreateProjectUseCase.
// Insert в kaname.projects; FK projects_account_fk SQLSTATE 23503 →
// FailedPrecondition с verbatim "Account <id> not found";
// UNIQUE projects_account_name_unique → AlreadyExists.

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	corevalidate "github.com/PRO-Robotech/corelib/validate"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

// ObjectReconciler — narrow post-commit port (rbac-contract-a-fix, C-01b /
// issue kacho-iam#232): SYNCHRONOUSLY materialize the per-object access on a freshly-created
// iam-native object right after the create writer-tx commits. Under the flat rights
// model (Contract-A) the `<rel> from account` ACCESS cascade on iam leaf types is
// gone, so the owner's / account-admin's per-object admin/v_* tuple on project:<id>
// is materialized per-object by the reconciler — and the async event drain races a
// client that GETs the project right after the Operation reports done (iam-project
// newman `get-confirms` 403). The sync call closes that race. Implemented by
// reconcile.Reconciler (the SAME single materialization path the worker drives).
// nil-safe: when unwired the co-committed reconcile event + periodic sweep still
// materialize it, just not synchronously.
type ObjectReconciler interface {
	// ReconcileObjectForward is the ADDITIVE forward fast-path for the freshly-created
	// project-AS-OBJECT (iam.project): it materializes ONLY that new project's per-object
	// owner/admin tuples across the matching bindings while holding NO advisory lock at
	// all (neither EXCLUSIVE nor SHARE, no O(scope) recompute), the throughput fix for the owner-tuple
	// materialization lag under a parallel project-create burst. It transparently delegates
	// to the FULL ReconcileObject if the object already has members (delete-stale guard).
	ReconcileObjectForwardNoStale(ctx context.Context, objectType, objectID string) error
	// ReconcileObjectForward — СТОРОЖЕВОЙ вход того же прохода: он сперва читает,
	// есть ли у объекта члены, и при непустом наборе уходит на полный проход ради
	// снятия устаревших. Пути СОЗДАНИЯ он не нужен (доказательство — выше), но
	// остаётся в порту: его зовёт правка того же пакета, где прежние факты есть
	// и снятие устаревших — как раз предмет.
	ReconcileObjectForward(ctx context.Context, objectType, objectID string) error
	// ReconcileObject is the FULL EXCLUSIVE object-fan-out (async at-least-once backstop —
	// delete-stale / audit / sweep), driven by the reconcile worker off the co-committed
	// reconcile-outbox event, not the create hot-path.
	ReconcileObject(ctx context.Context, objectType, objectID string) error
}

type CreateProjectUseCase struct {
	creationAuthorityRequired bool
	commandFor                func(context.Context) (kanamerepo.ProjectCreationWriter, error)
	crudConfigured            bool
	crudFactory               kanamerepo.ProjectCreateWriterFactory
	repo                      Repo
	opsRepo                   operations.Repo
	// Optional hook into the rights model. When wired, a freshly-created Project also
	// gets its `project:<id>#account@account:<account_id>` hierarchy tuple written
	// so the `from account` cascades resolve — without it
	// the api-gateway per-RPC authz middleware can never authorise a
	// project-scoped Get/Update/Delete.
	relations  clients.RelationStore
	reconciler ObjectReconciler // rbac-contract-a-fix / kacho-iam#232 — optional, nil-safe
	logger     *slog.Logger
}

func NewCreateProjectUseCase(r Repo, opsRepo operations.Repo) *CreateProjectUseCase {
	return &CreateProjectUseCase{repo: r, opsRepo: opsRepo}
}

// RequireProjectCreationAuthority closes the RPC until a protected writer is wired.
func (u *CreateProjectUseCase) RequireProjectCreationAuthority() *CreateProjectUseCase {
	u.creationAuthorityRequired = true
	return u
}

// WithProjectCreateCommand wires the enrolled Gen1 owner command. A missing
// enrolled command makes the configured route unavailable.
func (u *CreateProjectUseCase) WithProjectCreateCommand(command kanamerepo.ProjectCreationWriter) *CreateProjectUseCase {
	return u.WithProjectCreateCommandLoader(func(context.Context) (kanamerepo.ProjectCreationWriter, error) {
		return command, nil
	})
}

// WithProjectCreateCommandLoader selects and verifies the Gen1 executor before creating an operation.
func (u *CreateProjectUseCase) WithProjectCreateCommandLoader(load func(context.Context) (kanamerepo.ProjectCreationWriter, error)) *CreateProjectUseCase {
	u.commandFor = func(ctx context.Context) (kanamerepo.ProjectCreationWriter, error) {
		if load == nil {
			return nil, iamerr.ErrUnavailable
		}
		return load(ctx)
	}
	return u
}

// WithRelationStore wires the project→account hierarchy-tuple writer.
func (u *CreateProjectUseCase) WithRelationStore(relations clients.RelationStore, logger *slog.Logger) *CreateProjectUseCase {
	u.relations = relations
	u.logger = logger
	return u
}

// WithObjectReconciler wires the post-commit synchronous per-object materializer
// (rbac-contract-a-fix, C-01b / issue kacho-iam#232). nil-safe.
func (u *CreateProjectUseCase) WithObjectReconciler(r ObjectReconciler) *CreateProjectUseCase {
	u.reconciler = r
	return u
}

func (u *CreateProjectUseCase) Execute(ctx context.Context, p domain.Project) (*operations.Operation, error) {
	// Anti-anonymous: anonymous Project.Create в чужой Account.
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	if u.commandFor == nil && u.crudFactory == nil {
		if err := shared.RejectAccessLabelsWrite(p.AccessLabels, nil); err != nil {
			return nil, err
		}
	}
	if p.AccountID == "" {
		return nil, shared.InvalidArg("account_id", "account_id required")
	}
	if err := shared.ValidateAccountID(string(p.AccountID)); err != nil {
		return nil, err
	}
	// Идентификатор рождается ДО проверки имени намеренно: пустое имя — законный
	// вход создания и означает «назови сам», а умолчание производится ОТ
	// ИДЕНТИФИКАТОРА, значит подставить его раньше нечем (kacho#1279). Проверка формы
	// после подстановки судит ровно то, что будет записано.
	projID := ids.NewID(domain.PrefixProject)
	p.Name = domain.ProjectName(corevalidate.NameOrDefault(string(p.Name), projID))

	if err := p.Validate(); err != nil {
		return nil, shared.MapValidationErr(err)
	}

	var command kanamerepo.ProjectCreationWriter
	if u.commandFor != nil {
		var err error
		command, err = u.commandFor(ctx)
		if err != nil || command == nil {
			return nil, shared.MapRepoErrAt(ctx, iamerr.ErrUnavailable)
		}
	}
	if u.creationAuthorityRequired && command == nil && u.crudFactory == nil {
		return nil, shared.MapRepoErrAt(ctx, iamerr.ErrUnavailable)
	}

	op, err := operations.NewFromContext(ctx,
		domain.PrefixOperationIAM,
		fmt.Sprintf("Create project %s", p.Name),
		// account_id denormalized into operations.account_id (D-8) so the
		// account-scoped module list surfaces this Project op. Non-first field —
		// corelib extractResourceID still picks project_id for resource_id.
		&iamv1.CreateProjectMetadata{ProjectId: projID, AccountId: string(p.AccountID)},
	)
	if err != nil {
		return nil, err
	}
	attachOperation, err := shared.AdmitResourceCreation(ctx, u.opsRepo, op)
	if err != nil {
		return nil, err
	}

	actor := authzguard.PrincipalUserID(ctx)
	p.ID = domain.ProjectID(projID)
	crudPrincipal := operations.PrincipalFromContext(ctx)
	shared.RunOperation(ctx, u.opsRepo, op.ID, func(ctx context.Context) (*anypb.Any, error) {
		ctx = attachOperation(ctx)
		ctx = operations.WithPrincipal(ctx, crudPrincipal)
		return u.doCreate(ctx, p, actor, command)
	})
	return &op, nil
}

func (u *CreateProjectUseCase) doCreate(ctx context.Context, p domain.Project, actor string, command kanamerepo.ProjectCreationWriter) (*anypb.Any, error) {
	var created domain.Project
	var err error
	if command != nil {
		created, err = command.CreateProject(ctx, p, grantpolicy.Actor(ctx))
		err = shared.MapRepoErrAt(ctx, err)
	} else {
		created, err = u.createWithWriter(ctx, p, actor)
	}
	if err != nil {
		return nil, err
	}

	// rbac-contract-a-fix (forward-mat, C-01b / issue kacho-iam#232): SYNCHRONOUSLY materialize
	// the per-object access on the just-committed project so the owner / account-admin
	// per-object admin/v_* tuple is observable when the Operation reports done — closing
	// the GET-after-create race the async event drain would otherwise lose under the flat
	// model (iam-project newman `get-confirms` 403). The owner `*.*` ARM_ANCHOR over
	// iam.project finds this brand-new project (IAMDirectSelectorBindingsMatchingObject,
	// arm='anchor') and emits the admin tuple into the journal, out of which a trigger
	// folds the direct fact in the same transaction — so the grant is a fact before this
	// returns, with nothing to catch up on. Best-effort/non-fatal: the project is durably
	// created and the co-committed reconcile event + periodic sweep are the at-least-once
	// backstop. nil-safe.
	//
	// IAM-FMB throughput fix: the sync post-commit materialization takes the ADDITIVE
	// forward (ReconcileObjectForward, NO advisory lock at all, single-object — the project is
	// brand-new so there is NOTHING stale to delete) instead of the FULL EXCLUSIVE
	// ReconcileObject, whose per-binding advisory lock + O(scope) recompute serialized on
	// the SINGLE owner/account binding every project of an account shares → the owner-tuple
	// materialization lagged past the client read-your-writes retry budget under a parallel
	// project-create burst. The forward delegates to the FULL path on a re-materialization
	// with existing members (delete-stale guard); the FULL ReconcileObject REMAINS the
	// async at-least-once backstop, driven by the co-committed reconcile event.
	u.reconcileObject(ctx, "iam.project", string(created.ID))

	return marshalProject(created)
}

func (u *CreateProjectUseCase) createWithWriter(ctx context.Context, p domain.Project, actor string) (domain.Project, error) {
	return shared.DoWithOperationTx(ctx, u.crudRepo(p),
		func(ctx context.Context, w Writer) (domain.Project, error) {
			inserted, ierr := w.ProjectsW().Insert(ctx, p)
			if ierr != nil {
				return domain.Project{}, ierr
			}
			// Durable audit_outbox row atomic with the INSERT (запрет #10).
			payload := map[string]any{
				"actor":         actor,
				"resource_type": "project",
				"resource_id":   string(inserted.ID),
				"account_id":    string(inserted.AccountID),
				"name":          string(inserted.Name),
			}
			if len(inserted.AccessLabels) != 0 {
				payload["access_labels"] = inserted.AccessLabels
			}
			if aerr := w.EmitAuditEvent(ctx, service.AuditEvent{
				EventType:       auditEventProjectCreated,
				TenantAccountID: string(inserted.AccountID),
				Payload:         payload,
			}); aerr != nil {
				return domain.Project{}, aerr
			}
			// FGA hierarchy parent-pointer intents co-committed in the SAME writer-tx
			// (запрет #10):
			//   account:<acc>#account@project:<id>            — project→account
			//     hierarchy ancestor pointer.
			//   cluster:cluster_root#cluster@project:<id> — SEC-L cluster
			//     pointer so `... or system_viewer from cluster` resolves.
			// These wire the project into the hierarchy (account/project remain
			// verb-bearing ancestors in the flat model). The owner's per-object
			// admin/v_* on project:<id> itself is MATERIALIZED by the reconciler (owner
			// `*.*` ARM_ANCHOR over iam.project, see the reconcile-event emit below),
			// not derived from a leaf `from account` cascade.
			// Shape from domain.Project.StructuralFacts — the SAME projection
			// internal/authzcascade supplies as a request-scoped fact, so the tiers
			// above resolve before this intent is delivered. One projection, so the
			// delivered and the request-time answers cannot drift apart.
			if ferr := w.EmitFGARelationWrite(ctx, projectStructuralTuples(inserted)); ferr != nil {
				return domain.Project{}, ferr
			}
			// rbac-contract-a-fix (forward-mat, C-01b): co-commit a reconcile event
			// in the SAME writer-tx (ban #10) so the owner `*.*` (and any other
			// ARM_ANCHOR/ARM_NAMES) binding materializes its per-object admin/v_*
			// tuple on the brand-new project — observable on the change event (≤2s),
			// not only on the periodic sweep.
			if rerr := w.EmitReconcileEvent(ctx, shared.ReconcileEventUpsert, "iam.project", string(inserted.ID)); rerr != nil {
				return domain.Project{}, rerr
			}
			return inserted, nil
		})
}

// reconcileObject runs the post-commit synchronous per-object materialization via the
// ADDITIVE forward fast-path (nil-safe, non-fatal — logs and proceeds; the co-committed
// reconcile event + periodic sweep are the at-least-once backstop).
func (u *CreateProjectUseCase) reconcileObject(ctx context.Context, objectType, objectID string) {
	if u.reconciler == nil {
		return
	}
	if rerr := u.reconciler.ReconcileObjectForwardNoStale(ctx, objectType, objectID); rerr != nil && u.logger != nil {
		u.logger.Error("project create: object forward reconcile failed (event/sweep will retry)",
			"object_type", objectType, "object_id", objectID, "err", rerr)
	}
}

// projectStructuralTuples adapts domain.Project.StructuralFacts to the outbox intent
// type. The projection itself lives in domain (structural_tuple.go) because
// internal/authzcascade reads it too — see the note there.
func projectStructuralTuples(p domain.Project) []service.RelationTuple {
	facts := p.StructuralFacts()
	out := make([]service.RelationTuple, 0, len(facts))
	for _, st := range facts {
		out = append(out, service.RelationTuple{User: st.User, Relation: st.Relation, Object: st.Object})
	}
	return out
}
