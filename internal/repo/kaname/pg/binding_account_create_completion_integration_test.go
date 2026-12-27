// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestBindingAccountCreateRequiresCompletedBody(t *testing.T) {
	w := sevenCRUDPublicFixture(t, "account.create", "")
	r := bindingFunctionalRequestRig(t, w.r, context.WithoutCancel(w.ctx))
	w.ctx = r.ctx
	var postgresMajor int
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT current_setting('server_version_num')::int / 10000").Scan(&postgresMajor))
	require.Equal(t, 16, postgresMajor)

	// The ordinary LOGIN can observe a few facts of its own signed transaction
	// through this read-only fixture. It still has no access to the manifest.
	_, err := r.admin.Exec(r.ctx, `
		CREATE FUNCTION kaname.test_account_create_birth_state(p_account text)
		RETURNS TABLE(step integer, audits integer, revision bigint, births bigint)
		LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
			SELECT (m->>'object_command')::integer, jsonb_array_length(m->'consumed_audit_ids'),
				(SELECT e.revision FROM ONLY kaname.authority_binding_epoch e WHERE e.scope=p_account),
				(SELECT count(*) FROM ONLY kaname_reconcile.binding_account_create_delta d WHERE d.keys[2]=p_account)
			FROM (SELECT kaname._authority_resource_manifest_v2() AS m) state
			WHERE m->'intent'->>'command'='account.create' AND m#>>'{intent,input,Account,ID}'=p_account
		$$;
		REVOKE ALL ON FUNCTION kaname.test_account_create_birth_state(text) FROM PUBLIC;
		GRANT EXECUTE ON FUNCTION kaname.test_account_create_birth_state(text) TO `+pgx.Identifier{r.role}.Sanitize())
	require.NoError(t, err)

	trace := &accountCreateCompletionTrace{observer: r.admin}
	cfg := r.runtime.Config()
	cfg.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	writer := r
	writer.runtime, writer.repo = pool, kanamepg.New(pool, nil)
	full, contract := fullContractRepository(t, writer)
	w.ctx = contract.Context(r.ctx)
	factory, err := kanamepg.NewCRUDWriters(w.ctx, full, r.bundle)
	require.NoError(t, err)

	before := readProjectAccountCreateEpochs(t, r)
	create := accountapp.NewCreateAccountUseCase(full, w.ops).RequireAccountCreationAuthority().
		WithRelationStore(w.door, nil).WithAccountCreateWriter(factory)
	handler := accountapp.NewHandler(create, nil, nil, nil, nil)
	op, err := handler.Create(declarerCtx(w.ctx, w.actor), &iamv1.CreateAccountRequest{Name: "account-birth-completion"})
	require.NoError(t, err)
	require.NotNil(t, op)
	done := sevenCRUDOwnOperation(t, w, op.GetId())
	require.Nil(t, done.Error)
	require.NotNil(t, done.Response)
	meta := accountCreateGrantMetadata(t, done)

	trace.mu.Lock()
	probes := trace.probes
	trace.mu.Unlock()
	require.Len(t, probes, 1, "the final owner audit must reach the probe exactly once")
	p := probes[0]
	require.NoError(t, p.err)
	require.Equal(t, meta.GetAccountId(), p.account)
	require.Equal(t, 11, p.step)
	require.Equal(t, 1, p.audits, "the step has been reserved but the last audit still has to run")
	require.EqualValues(t, 6, p.revision, "the FULL scope must already have its final revision")
	require.False(t, p.manifestReadable)
	require.False(t, p.visibleOutside, "another connection saw the uncommitted account or birth")

	after := readProjectAccountCreateEpochs(t, r)
	checkProjectAccountCreateCommit(t, r, w.actor, meta, 1, before, after)
	var committedBirths int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*)
		FROM ONLY kaname_reconcile.binding_account_create_delta d
		JOIN ONLY kaname.accounts a ON a.id=d.keys[2] AND a.xmin=d.xmin
		JOIN ONLY kaname.authority_binding_epoch e ON e.scope=a.id AND e.xmin=d.xmin
			AND e.generation=d.event_xid::text AND e.revision=d.account_revision
		WHERE d.keys[1]=$1 AND d.keys[2]=$2 AND d.keys[3]=$3`,
		w.actor, meta.GetAccountId(), meta.GetDefaultProjectId()).Scan(&committedBirths))
	require.Equal(t, 1, committedBirths, "the completed transaction must publish exactly one birth")
	t.Logf("before last audit: step=%d consumed_audits=%d scope_revision=%d births=%d, committed_births=%d",
		p.step, p.audits, p.revision, p.births, committedBirths)
	require.Zero(t, p.births, "forcing the deferred trigger must never certify an unfinished account body")
}

type accountCreateCompletionProbe struct {
	account                          string
	step, audits                     int
	revision, births                 int64
	manifestReadable, visibleOutside bool
	err                              error
}

type accountCreateCompletionTrace struct {
	observer *pgxpool.Pool
	mu       sync.Mutex
	probes   []accountCreateCompletionProbe
}

func (tr *accountCreateCompletionTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(q.SQL, "INSERT INTO kaname.audit_outbox(") && len(q.Args) == 6 && q.Args[1] == personalGrantAuditType {
		account, ok := q.Args[2].(*string)
		if !ok || account == nil {
			return ctx
		}
		p := accountCreateCompletionProbe{account: *account}
		p.err = tr.probe(ctx, conn, &p)
		tr.mu.Lock()
		tr.probes = append(tr.probes, p)
		tr.mu.Unlock()
	}
	return ctx
}

func (*accountCreateCompletionTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func (tr *accountCreateCompletionTrace) probe(ctx context.Context, conn *pgx.Conn, p *accountCreateCompletionProbe) (err error) {
	_, err = conn.Exec(ctx, "SAVEPOINT account_birth_completion")
	if err != nil {
		return err
	}
	// Rewind the early check so that the normal RPC can run the same
	// deferred trigger again on COMMIT, after consuming the last audit.
	defer func() {
		_, rewindErr := conn.Exec(ctx, "ROLLBACK TO SAVEPOINT account_birth_completion")
		_, releaseErr := conn.Exec(ctx, "RELEASE SAVEPOINT account_birth_completion")
		err = errors.Join(err, rewindErr, releaseErr)
	}()
	if _, err = conn.Exec(ctx, "SET CONSTRAINTS kaname.binding_account_create_delta IMMEDIATE"); err != nil {
		return err
	}
	if err = conn.QueryRow(ctx, `SELECT s.*,
		has_table_privilege('pg_temp.kaname_authority_resource_manifest'::regclass, 'SELECT')
		FROM kaname.test_account_create_birth_state($1) s`, p.account).
		Scan(&p.step, &p.audits, &p.revision, &p.births, &p.manifestReadable); err != nil {
		return err
	}
	return tr.observer.QueryRow(ctx, `SELECT
		EXISTS(SELECT FROM ONLY kaname.accounts WHERE id=$1) OR
		EXISTS(SELECT FROM ONLY kaname_reconcile.binding_account_create_delta WHERE keys[2]=$1)`,
		p.account).Scan(&p.visibleOutside)
}
