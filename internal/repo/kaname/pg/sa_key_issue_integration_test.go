// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"log/slog"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	sakeys "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/sa_keys"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestEnrolledSAKeyIssueRequiresHeldGrantForForeignRegistry(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	editor := seedMemberUser(t, r.ctx, r.admin, r.a, "sa-key-local-editor")
	foreign := seedMemberUser(t, r.ctx, r.admin, r.b, "sa-key-foreign-grant")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`,
		[]string{editor, foreign})
	require.NoError(t, err)
	exposed := seedSA(t, r.ctx, owner, domain.AccountID(r.a), "sa-key-foreign-registry")
	recoveryTarget := string(seedSA(t, r.ctx, owner, domain.AccountID(r.a), "sa-key-commit-recovery").ID)
	plain := make(map[string]domain.ServiceAccountID)
	for _, kind := range []string{"secret", "keypair", "federated"} {
		for _, profile := range []string{"prepared", "active", "full"} {
			plain[kind+"-"+profile] = seedSA(t, r.ctx, owner, domain.AccountID(r.a), "sa-key-"+kind+"-"+profile).ID
		}
	}
	method := groupLifecycleBinding(t, r, r.a, editor, "sa_key_method", domain.Rule{
		Module: "iam", Resources: []string{"serviceAccount"}, Verbs: []string{"update"},
	})
	grant := groupLifecycleBinding(t, r, r.b, foreign, "sa_key_registry_get", domain.Rule{
		Module: "registry", Resources: []string{"registries"}, Verbs: []string{"get"},
	})
	var roleID domain.RoleID
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT role_id FROM kaname.access_bindings WHERE id=$1`, grant).Scan(&roleID))
	tx, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(r.ctx)) }()
	binding, err := bindingset.Insert(r.ctx, tx.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID("acb")), RoleID: roleID,
		SubjectType: domain.SubjectTypeServiceAccount, SubjectID: domain.SubjectID(exposed.ID),
		ResourceType: "account", ResourceID: r.b, Scope: domain.ScopeAccount,
		Target: domain.AccessTarget{AllInScope: true}, Status: domain.AccessBindingStatusActive,
	})
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	catalog := rolePolicyCatalog(t, r)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, catalog), slog.Default(), catalog)
	for _, id := range []domain.AccessBindingID{method, grant, binding.ID} {
		require.NoError(t, engine.ReconcileBinding(r.ctx, id))
	}

	historyAdmin := seedCredentialHistoryAdmin(t, r)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	bootstrapPEM := saKeyIssuePublicPEM(t)
	digest := sha256.Sum256([]byte(bootstrapPEM))
	_, err = r.admin.Exec(r.ctx, `SELECT kaname.authority_sa_key_issue_install_v1($1::regrole,$2::regrole,$3)`,
		r.role, seatName, hex.EncodeToString(digest[:]))
	require.NoError(t, err)
	// The owner can repeat the ordinary runtime provisioning after enrollment.
	// The writer must still confirm the statement-level guards on both tables.
	_, err = r.admin.Exec(r.ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, r.role)
	require.NoError(t, err)
	active, err := r.repo.SAKeyIssueAdmissionActive(r.ctx)
	require.NoError(t, err)
	require.True(t, active)
	_, err = r.runtime.Exec(r.ctx, `SELECT kaname.authority_sa_key_issue_execute_v1(clock_timestamp())`)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = seat.Exec(r.ctx, `SELECT kaname.authority_sa_key_issue_execute_v1(clock_timestamp())`)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = r.runtime.Exec(r.ctx, `INSERT INTO kaname.service_account_oauth_clients(id,sva_id,created_by_user_id,credential_kind)
		VALUES($1,$2,$3,'KEYPAIR')`, ids.NewID(domain.PrefixSAOAuthClient), exposed.ID, editor)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = r.runtime.Exec(r.ctx, `INSERT INTO kaname.federated_trusted_issuers(issuer,subject,sa_oauth_client_id,public_key_pem,key_algorithm)
		VALUES('issuer','subject',$1,$2,'ES256')`, ids.NewID(domain.PrefixSAOAuthClient), bootstrapPEM)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = r.runtime.Exec(r.ctx, `SELECT kaname.authority_sa_key_bootstrap_v1($1,$2)`, saKeyIssuePublicPEM(t), "evt_0000000000000000000000")
	requireAccessDefinitionSQLState(t, err, "42501")

	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
	allowed, err := door.Check(r.ctx, "user:"+editor, "v_update", "iam_service_account:"+string(exposed.ID))
	require.NoError(t, err)
	require.True(t, allowed, "the caller satisfies the route relation on the actual target")
	ops := operationRecoveryRepo(t, r.runtime)

	check := func(t *testing.T, ctx context.Context, writer sakeys.IssueWriter, suffix string) {
		t.Helper()
		repo := kanamepg.NewSAOAuthClientRepo(r.runtime)
		issue := sakeys.NewIssueSAKeyUseCase(repo, kanamepg.NewPoolTxBeginner(r.runtime), ops).WithOwnIssuance()
		handler := sakeys.NewHandler(issue, nil, nil)
		handler.RequireIssueWriter(writer)
		for _, spec := range []struct {
			name  string
			kind  iamv1.CredentialKind
			trust []*iamv1.TrustedSubject
		}{
			{"secret", iamv1.CredentialKind_CREDENTIAL_KIND_SECRET, nil},
			{"keypair", iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR, nil},
			{"federated", iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED, []*iamv1.TrustedSubject{{
				Issuer: "https://issuer.example.com", SubjectPattern: "^job-" + suffix + "$", PublicKeyPem: bootstrapPEM, KeyAlgorithm: "ES256",
			}}},
		} {
			t.Run(spec.name, func(t *testing.T) {
				for _, tc := range []struct {
					id       domain.ServiceAccountID
					decision codes.Code
				}{
					{exposed.ID, codes.PermissionDenied},
					{plain[spec.name+"-"+suffix], codes.OK},
				} {
					req := &iamv1.IssueSAKeyRequest{ServiceAccountId: string(tc.id), Name: spec.name + "-" + suffix,
						TtlSeconds: 120, CredentialKind: spec.kind, TrustedSubjects: spec.trust}
					result, err := handler.Issue(declarerCtx(ctx, editor), req)
					require.NoError(t, err)
					done := awaitOperation(t, ctx, ops, result.GetId())
					meta := new(iamv1.IssueSAKeyMetadata)
					require.NoError(t, done.Metadata.UnmarshalTo(meta))
					require.Equal(t, r.a, meta.GetAccountId())
					id := meta.GetKeyId()
					var count, trust, audits int
					require.NoError(t, r.admin.QueryRow(ctx, `SELECT
					  (SELECT count(*) FROM kaname.service_account_oauth_clients WHERE id=$1 AND sva_id=$2),
					  (SELECT count(*) FROM kaname.federated_trusted_issuers WHERE sa_oauth_client_id=$1),
					  (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.sa_key.issued' AND event_payload->>'key_id'=$1)`,
						id, tc.id).Scan(&count, &trust, &audits))
					if tc.decision != codes.OK {
						require.NotNil(t, done.Error)
						require.Equal(t, int32(tc.decision), done.Error.Code, done.Error.Message)
						require.Nil(t, done.Response)
						require.Equal(t, [3]int{}, [3]int{count, trust, audits})
						continue
					}
					require.Nil(t, done.Error)
					require.Equal(t, [3]int{1, len(spec.trust), 1}, [3]int{count, trust, audits})
					requireCommittedIssue(t, r, done.ID, id, "service_account_oauth_clients")
					requirePublicIssueReads(t, declarerCtx(ctx, editor), ops, done)
					response := new(iamv1.IssueSAKeyResponse)
					require.NoError(t, done.Response.UnmarshalTo(response))
					require.True(t, response.GetSecret() == "" && response.GetPrivateKeyPem() == "" && response.GetClientSecret() == "")
					require.Equal(t, id, response.GetKeyId())
					if spec.kind != iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED {
						require.True(t, result.GetDone() && result.GetError() == nil)
						require.NoError(t, result.GetResponse().UnmarshalTo(response))
						require.Equal(t, id, response.GetKeyId())
						require.Equal(t, spec.kind == iamv1.CredentialKind_CREDENTIAL_KIND_SECRET, response.GetSecret() != "")
						require.Equal(t, spec.kind == iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR, response.GetPrivateKeyPem() != "")
					}
					if spec.kind == iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR {
						toggle := func(on bool) {
							t.Helper()
							if suffix == "full" {
								var rev int64
								require.NoError(t, r.admin.QueryRow(ctx, `SELECT revision FROM kaname.authority_account_access_state WHERE account_id=$1`, r.a).Scan(&rev))
								setSuspensionFixture(t, r, r.a, on, rev)
							} else {
								setGen1Suspension(t, r, r.a, on)
							}
						}
						list := func(want int) {
							t.Helper()
							keys, next, e := repo.List(ctx, tc.id, "", 1)
							require.NoError(t, e)
							require.Empty(t, next)
							require.Len(t, keys, want)
						}
						list(1)
						row, e := repo.Get(ctx, domain.SAOAuthClientID(id))
						require.NoError(t, e)
						row.ID = domain.SAOAuthClientID(ids.NewID(domain.PrefixSAOAuthClient))
						row.Name = domain.OAuthClientName("deferred-" + suffix)
						toggle(true)
						list(0)
						_, _, e = repo.AccountForServiceAccount(ctx, tc.id)
						require.ErrorIs(t, e, iamerr.ErrNotFound)
						actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(editor)}
						_, e = writer.IssueSAKey(declarerCtx(ctx, editor), actor, row)
						require.ErrorIs(t, e, iamerr.ErrPermissionDenied)
						var stored bool
						require.NoError(t, r.admin.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.service_account_oauth_clients WHERE id=$1)`, row.ID).Scan(&stored))
						require.False(t, stored)
						toggle(false)
						list(1)
						_, e = writer.IssueSAKey(declarerCtx(ctx, editor), actor, row)
						require.NoError(t, e)
					}
					touch, err := r.runtime.Begin(ctx)
					require.NoError(t, err)
					defer func() { _ = touch.Rollback(context.WithoutCancel(ctx)) }()
					require.NoError(t, repo.TouchLastUsed(ctx, touch, domain.SAOAuthClientID(id), time.Now()))
					require.NoError(t, touch.Commit(ctx))
					_, err = r.runtime.Exec(ctx, `UPDATE kaname.service_account_oauth_clients SET description='rewritten' WHERE id=$1`, id)
					requireAccessDefinitionSQLState(t, err, "42501")
				}
			})
		}
	}

	t.Run("prepared", func(t *testing.T) {
		writer, err := kanamepg.NewStagedSAKeyIssueWriter(r.ctx, r.repo, kanamepg.New(seat, nil), r.bundle)
		if err != nil {
			logSAKeyIssueReadiness(t, r, seatName)
		}
		require.NoError(t, err)
		check(t, r.ctx, writer, "prepared")
	})
	t.Run("commit-recovery", func(t *testing.T) {
		route := credentialRecoveryRoute{
			table: "kaname.service_account_oauth_clients", targetColumn: "sva_id", target: recoveryTarget, event: "iam.sa_key.issued", auditKey: "key_id",
			actor: editor, outsider: foreign, admin: historyAdmin,
			issuer: func(t *testing.T, runtime, executor *pgxpool.Pool) credentialRecoveryCall {
				writer, err := kanamepg.NewStagedSAKeyIssueWriter(r.ctx, kanamepg.New(runtime, nil), kanamepg.New(executor, nil), r.bundle)
				require.NoError(t, err)
				uc := sakeys.NewIssueSAKeyUseCase(kanamepg.NewSAOAuthClientRepo(runtime), kanamepg.NewPoolTxBeginner(runtime), operationRecoveryRepo(t, runtime)).
					WithOwnIssuance()
				h := sakeys.NewHandler(uc, nil, nil)
				h.RequireIssueWriter(writer)
				return func(ctx context.Context, kind iamv1.CredentialKind, name string) (*operationpb.Operation, error) {
					return h.Issue(ctx, &iamv1.IssueSAKeyRequest{ServiceAccountId: recoveryTarget, TtlSeconds: 3600, CredentialKind: kind, Name: name})
				}
			},
		}
		testCredentialCommitRecovery(t, r, seat, route)
		t.Run("substituted-admissions", func(t *testing.T) {
			testCredentialAdmissionSubstitutions(t, r, route)
		})
		t.Run("cancel-wins", func(t *testing.T) {
			testCredentialIssueLosesFence(t, r, seat, route, true)
		})
		t.Run("recovery-wins", func(t *testing.T) {
			testCredentialIssueLosesFence(t, r, seat, route, false)
		})
		t.Run("independent-admissions", func(t *testing.T) {
			testCredentialIssueQuota(t, r, seat, route, "iam.serviceAccount.credential")
		})
	})
	t.Run("active", func(t *testing.T) {
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		writer, err := kanamepg.NewStagedSAKeyIssueWriter(r.ctx, r.repo, kanamepg.New(seat, nil), r.bundle)
		if err != nil {
			logSAKeyIssueReadiness(t, r, seatName)
		}
		require.NoError(t, err)
		check(t, r.ctx, writer, "active")
	})
	t.Run("full", func(t *testing.T) {
		require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
		full, contract := fullContractActivate(t, r)
		roleWriters := groupCreationRoleWriters(t, r, full, seat)
		writer, err := kanamepg.NewEnrolledSAKeyIssueWriter(r.ctx, roleWriters, 0, "")
		if err != nil {
			logSAKeyIssueReadiness(t, r, seatName)
		}
		require.NoError(t, err)
		check(t, contract.Context(r.ctx), writer, "full")
	})

	provision, err := kanamepg.NewPoolTxBeginner(r.runtime).Begin(r.ctx)
	require.NoError(t, err)
	defer func() { _ = provision.Rollback(context.WithoutCancel(r.ctx)) }()
	bootstrap := kanamepg.NewBootstrapStore(r.runtime)
	require.NoError(t, bootstrap.EnsureMapping(r.ctx, provision, domain.ServiceAccountOAuthClient{PublicKeyPEM: bootstrapPEM}))
	require.NoError(t, provision.Commit(r.ctx))
	var bootstrapAudit int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname.audit_outbox
        WHERE event_type='iam.sa_key.bootstrap_provisioned' AND event_payload->>'key_id'='soc_db27d17291ff453b6'`).Scan(&bootstrapAudit))
	require.Equal(t, 1, bootstrapAudit)
}

// Both callers hold the method and cluster authority. Only one holds the
// exact access-label definition carried by the same enabled target.
func TestEnrolledSAKeyIssueRequiresExactHeldApplyAccessLabel(t *testing.T) {
	w, _, _ := seedServiceAccountHeldApply(t)
	r := w.r
	owner := lifecycleOwner(r)
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	_, err := r.admin.Exec(r.ctx, `SELECT kaname.authority_sa_key_issue_install_v1($1::regrole,$2::regrole,NULL)`, r.role, seatName)
	require.NoError(t, err)

	check := func(t *testing.T, ctx context.Context, writer sakeys.IssueWriter, profile string) {
		t.Helper()
		repo := kanamepg.NewSAOAuthClientRepo(r.runtime)
		issue := sakeys.NewIssueSAKeyUseCase(repo, kanamepg.NewPoolTxBeginner(r.runtime), w.ops).WithOwnIssuance()
		handler := sakeys.NewHandler(issue, nil, nil)
		handler.RequireIssueWriter(writer)
		for _, tc := range []struct {
			actor string
			want  codes.Code
		}{{w.outsider, codes.PermissionDenied}, {w.actor, codes.OK}} {
			result, err := handler.Issue(declarerCtx(ctx, tc.actor), &iamv1.IssueSAKeyRequest{
				ServiceAccountId: string(w.sa.ID), Name: "held-apply-" + profile, TtlSeconds: 120,
				CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_SECRET,
			})
			require.NoError(t, err)
			done := awaitOperation(t, ctx, w.ops, result.GetId())
			meta := new(iamv1.IssueSAKeyMetadata)
			require.NoError(t, done.Metadata.UnmarshalTo(meta))
			id := meta.GetKeyId()
			require.NotEmpty(t, id)
			var keys, audits int
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT
				(SELECT count(*) FROM kaname.service_account_oauth_clients WHERE id=$1 AND sva_id=$2),
				(SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.sa_key.issued' AND event_payload->>'key_id'=$1)`,
				id, w.sa.ID).Scan(&keys, &audits))
			if tc.want == codes.PermissionDenied {
				require.NotNil(t, done.Error)
				require.EqualValues(t, tc.want, done.Error.Code, done.Error.Message)
				require.Nil(t, done.Response)
				require.Equal(t, [2]int{}, [2]int{keys, audits})
				continue
			}
			require.Nil(t, done.Error)
			require.NotNil(t, done.Response)
			require.Equal(t, [2]int{1, 1}, [2]int{keys, audits})
		}
	}

	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) {
			if phase == "active" {
				require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
			}
			writer, err := kanamepg.NewStagedSAKeyIssueWriter(r.ctx, r.repo, kanamepg.New(seat, nil), r.bundle)
			require.NoError(t, err)
			check(t, r.ctx, writer, phase)
		})
	}
	t.Run("full", func(t *testing.T) {
		require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
		full, contract := fullContractActivate(t, r)
		role := groupCreationRoleWriters(t, r, full, seat)
		writer, err := kanamepg.NewEnrolledSAKeyIssueWriter(r.ctx, role, 0, "")
		require.NoError(t, err)
		check(t, contract.Context(r.ctx), writer, "full")
	})
}

func logSAKeyIssueReadiness(t *testing.T, r protocolRig, seat string) {
	t.Helper()
	identity := r.bundle.Identity()
	var diagnostic string
	err := r.admin.QueryRow(r.ctx, `
SELECT jsonb_build_object(
 'generation', kaname._authority_sa_key_generation_v1($1,$2,$3,0,''),
 'phase', (SELECT phase FROM ONLY kaname.authority_semantic_identity WHERE singleton),
 'contract', (SELECT jsonb_build_array(required_contract,staged_contract) FROM ONLY kaname.authority_writer_contract WHERE singleton),
 'storage', (SELECT jsonb_agg(jsonb_build_object('table',c.relname,'owner',c.relowner=n.nspowner,
     'regular',c.relkind='r' AND c.relpersistence='p' AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules),
     'runtime_trigger',has_table_privilege($4,c.oid,'TRIGGER'),'executor_trigger',has_table_privilege($5,c.oid,'TRIGGER'),
     'runtime_truncate',has_table_privilege($4,c.oid,'TRUNCATE'),'executor_truncate',has_table_privilege($5,c.oid,'TRUNCATE')))
   FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.oid IN (
     'kaname.service_account_oauth_clients'::regclass,'kaname.federated_trusted_issuers'::regclass,'kaname.authority_sa_key_bootstrap_pin'::regclass)),
 'triggers', (SELECT jsonb_agg(jsonb_build_array(t.tgname,t.tgtype,t.tgenabled,t.tgfoid::regprocedure,encode(t.tgargs,'hex')))
   FROM pg_trigger t WHERE NOT t.tgisinternal AND t.tgrelid IN (
     'kaname.service_account_oauth_clients'::regclass,'kaname.federated_trusted_issuers'::regclass)),
 'procedures', (SELECT jsonb_agg(jsonb_build_object('name',p.proname,'owner',p.proowner=n.nspowner,'security_definer',p.prosecdef,
     'config',p.proconfig,'parallel',p.proparallel,'language',l.lanname,'return',p.prorettype::regtype,'set',p.proretset,'args',p.proargnames,
     'digest',encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),
     'runtime',has_function_privilege($4,p.oid,'EXECUTE'),'executor',has_function_privilege($5,p.oid,'EXECUTE')))
   FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_language l ON l.oid=p.prolang
   WHERE n.nspname='kaname' AND (p.proname LIKE '%authority_sa_key_%' OR p.proname='quota_count'))
)::text`, identity.ModelID, identity.CatalogID, identity.ProjectorVersion, r.role, seat).Scan(&diagnostic)
	if err != nil {
		t.Logf("SA key readiness diagnostics unavailable: %v", err)
		return
	}
	t.Logf("SA key readiness diagnostics: %s", diagnostic)
}

func saKeyIssuePublicPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}
