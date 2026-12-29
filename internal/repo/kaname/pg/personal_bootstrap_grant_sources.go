// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

// The SQL entry takes these locks before this RC source census. Every table
// is an ordinary local heap with no row security or inheritance. This makes
// negative predicates stable, including across raw and asynchronous writers.
var personalBootstrapSourceTables = []string{
	"access_binding_emitted_tuples", "access_binding_subjects", "access_binding_target_members", "access_bindings",
	"accounts", "authority_policy_epoch", "authority_role_access_label_rule", "catalog_module", "catalog_resource", "catalog_verb",
	"cluster_admin_grants", "clusters", "fga_outbox", "grant_delegations", "group_members", "groups", "memberships",
	"object_project_binding", "producer_source_receipt", "projects", "public_read_publication", "relation_fact",
	"resource_mirror", "resource_parent_edge", "resource_registration_pointer", "resource_registration_retirement",
	"resource_registration_scope", "role_bind_role_rule", "role_create_binding_rule", "role_rule_ref",
	"role_rule_selectors", "role_selector_verbs_pending", "role_verb", "roles", "service_accounts", "users",
}

func personalBootstrapLocks(ctx context.Context, tx pgx.Tx, budget *relverdict.AdministrativeReadBudget) error {
	if err := chargeNativePolicyBudget(budget, len(personalBootstrapSourceTables), 1); err != nil {
		return err
	}
	var complete, parallel bool
	err := tx.QueryRow(ctx, `SELECT count(*)=cardinality($1::text[]),
		to_regclass('pg_temp.kaname_parallel_registration') IS NOT NULL
		FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='kaname' AND c.relname=ANY($1)
		AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
		AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE i.inhparent=c.oid OR i.inhrelid=c.oid)
		AND EXISTS(SELECT FROM pg_catalog.pg_locks l WHERE l.locktype='relation' AND l.pid=pg_backend_pid()
		AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND l.relation=c.oid
		AND l.granted AND l.mode IN ('ExclusiveLock','AccessExclusiveLock'))`,
		personalBootstrapSourceTables).Scan(&complete, &parallel)
	if err != nil {
		return err
	}
	if parallel && !complete {
		if err := chargeNativePolicyBudget(budget, len(personalBootstrapSourceTables), 1); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT kaname.authority_parallel_registration_frontier_ready_v1($1)`,
			personalBootstrapSourceTables).Scan(&complete); err != nil {
			return err
		}
	}
	if !complete {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

func personalBootstrapAbsentKeys(ref domain.ResourceRef, model string) []resourceSourceKey {
	keys := make([]resourceSourceKey, 0, 14)
	for _, spec := range []struct {
		typ   string
		kinds []resourceSourceKind
	}{
		{ref.Type, []resourceSourceKind{resourceSourceIAMObject, resourceSourceMirror, resourceSourceObjectMembers, resourceSourceObjectLedger}},
		{model, []resourceSourceKind{resourceSourcePointerFacts, resourceSourceFactLedgerHolders, resourceSourceParentEdges, resourceSourceDescendantEdges, resourceSourceRegistrationScopes, resourceSourceProjectBinding, resourceSourceRegistrationPointers, resourceSourceObjectReceipts, resourceSourceObjectPublication, resourceSourceObjectRetirement}},
	} {
		for _, kind := range spec.kinds {
			keys = append(keys, resourceSourceKey{kind: kind, typ: spec.typ, id: ref.ID})
		}
	}
	return keys
}

func personalBootstrapAbsent(ctx context.Context, p *resourceParentCapture, ref domain.ResourceRef, model string) error {
	return personalBootstrapCheckAbsent(ctx, p, personalBootstrapAbsentKeys(ref, model), false)
}

// Only a wholly empty result can be accepted. Keep a separate negative
// witness per predicate. A sealed recheck must find every one of them and
// reread the same predicates after the frontier has been confirmed.
// Check the aggregate budget before classifying any nonempty result:
// two different predicates may supply the row that exceeds the limit.
func personalBootstrapCheckAbsent(ctx context.Context, p *resourceParentCapture, keys []resourceSourceKey, recheck bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(keys) == 0 || p == nil || p.tx == nil || p.source == nil {
		return kaname.ErrSourceUnconfirmed
	}
	c := p.source
	if c.sealed != recheck || c.lifetime == nil || c.lifetime.ended || c.lifetime.prepared != nil ||
		c.stageTX != p.tx || c.conn == nil || c.conn != p.tx.Conn() || c.lifetime.conn != c.conn || c.entries == nil || c.budget == nil {
		return kaname.ErrSourceUnconfirmed
	}
	missing := make([]resourceSourceKey, 0, len(keys))
	for _, k := range keys {
		rows, seen := c.entries[k]
		if len(rows) > 0 || (recheck && !seen) {
			return kaname.ErrSourceUnconfirmed
		}
		if recheck || !seen {
			missing = append(missing, k)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	left := c.budget.RemainingRows()
	if left == 0 {
		return kaname.ErrSourceReadLimit
	}
	query, args, err := personalBootstrapAbsentSQL(missing, left+1)
	if err != nil {
		return err
	}
	if err := chargeNativePolicyBudget(c.budget, 0, len(missing)); err != nil {
		return err
	}
	rows, err := p.tx.Query(ctx, query, args...)
	if err != nil {
		return err
	}
	found, err := scanResourceSourceRows(ctx, rows, c.budget, c.remainingBytes, false)
	if err != nil {
		return err
	}
	if len(found) > 0 {
		if recheck {
			return kaname.ErrAuthorityClassificationChanged
		}
		return kaname.ErrSourceUnconfirmed
	}
	if !recheck {
		for _, key := range missing {
			c.entries[key] = nil
		}
	}
	return nil
}

// Reuse the canonical physical-row reader including its binder and LIMIT.
// Only the two fixed statement shapes of this census are supported. The
// last LIMIT bounds the entire result by the same remaining-row sentinel.
func personalBootstrapAbsentSQL(keys []resourceSourceKey, limit int) (string, []any, error) {
	parts := make([]string, 0, len(keys))
	args := []any{limit}
	for _, k := range keys {
		sql, bind, err := resourceSourceSQL(k, limit)
		if err != nil {
			return "", nil, err
		}
		slot := func(i int) string { return "$" + strconv.Itoa(len(args)+i) }
		switch len(bind) {
		case 2:
			sql = strings.NewReplacer("$1", slot(1), "$2", "$1").Replace(sql)
		case 3:
			sql = strings.NewReplacer("$1", slot(1), "$2", slot(2), "$3", "$1").Replace(sql)
		default:
			return "", nil, kaname.ErrSourceUnconfirmed
		}
		if n, ok := bind[len(bind)-1].(int); !ok || n != limit {
			return "", nil, kaname.ErrSourceUnconfirmed
		}
		args = append(args, bind[:len(bind)-1]...)
		parts = append(parts, "("+sql+")")
	}
	return strings.Join(parts, " UNION ALL ") + " LIMIT $1", args, nil
}

// There is no OLD admitted issuer on either ceremony. An independently held
// recipient grant requires an affirmative Grant decision and cannot be silently
// activated by this command. Check the global recipient axes before narrowing
// to the object scopes. A group membership is deliberately unconfirmed here
// until its effective and restorable sources can be authorized separately.
// The catalog viewer flag covers only the separately proven migration source.
func personalBootstrapResidue(ctx context.Context, tx pgx.Tx, in kaname.PersonalBootstrapIntent, budget *relverdict.AdministrativeReadBudget, catalogViewer bool) (groupMembershipsAbsent bool, err error) {
	if err := chargeNativePolicyBudget(budget, 1, 23); err != nil {
		return false, err
	}
	coords := []string{"account:" + string(in.AccountID), "project:" + string(in.ProjectID), "iam_access_binding:" + string(in.OwnerBindingID), "iam_access_binding:" + string(in.ProjectBindingID)}
	if in.Fresh {
		coords = append(coords, "iam_user:"+string(in.UserID))
	}
	var catalogID any
	if catalogViewer {
		catalogID = personalBootstrapCatalogViewerID
	}
	var found bool
	err = tx.QueryRow(ctx, `WITH speakers AS (
		SELECT * FROM (VALUES ('user'::text,$1::text),('user','*'),('system_class','authenticated'),('system_class','anonymous')) AS s(typ,id)
	) SELECT
		NOT EXISTS(SELECT FROM ONLY kaname.group_members WHERE member_type='user' AND member_id=$1),
		EXISTS(SELECT FROM ONLY kaname.cluster_admin_grants g JOIN speakers s ON s.typ=g.subject_type AND s.id=g.subject_id)
		OR EXISTS(SELECT FROM ONLY kaname.access_binding_subjects bs JOIN speakers s ON s.typ=bs.subject_type AND s.id=bs.subject_id
		          JOIN ONLY kaname.access_bindings b ON b.id=bs.binding_id
		          WHERE b.status <> 'REVOKED' AND b.id IS DISTINCT FROM $7::text)
		OR EXISTS(SELECT FROM ONLY kaname.relation_fact f JOIN speakers s ON f.subject=s.typ||':'||s.id
		          WHERE NOT(f.subject='user:'||$1 AND f.object_type='iam_user' AND f.object_id=$1 AND f.relation='subject'
		                    AND f.condition_name='' AND f.condition_params='{}'::jsonb AND NOT $5::boolean)
		            AND NOT($7::text IS NOT NULL AND f.subject=$8 AND f.object_type='cluster' AND f.object_id=$9 AND f.relation='viewer'))
		OR EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples e JOIN speakers s ON e.fga_user=s.typ||':'||s.id
		          WHERE e.binding_id IS DISTINCT FROM $7::text)
		OR EXISTS(SELECT FROM ONLY kaname.producer_source_receipt r WHERE r.active AND (r.kind='publication'
				OR EXISTS(SELECT FROM speakers s WHERE r.subject_type=s.typ AND r.subject_id=s.id)))
		OR EXISTS(SELECT FROM ONLY kaname.public_read_publication WHERE published)
		OR EXISTS(SELECT FROM ONLY kaname.service_accounts WHERE created_by_type='user' AND created_by_id=$1)
		OR EXISTS(SELECT FROM ONLY kaname.accounts WHERE owner_user_id=$1)
		OR EXISTS(SELECT FROM ONLY kaname.grant_delegations WHERE delegated_by_type='user' AND delegated_by_id=$1 AND status='ACTIVE')
		OR EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE split_part(subject,'#',1)=ANY($2::text[]))
		OR EXISTS(SELECT FROM ONLY kaname.resource_registration_pointer WHERE subject=ANY($2::text[]) OR subject='iam_user:'||$1)
		OR EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE split_part(subject,'#',1)='iam_user:'||$1)
		OR EXISTS(SELECT FROM ONLY kaname.producer_source_receipt r WHERE r.catalog_type=ANY(ARRAY['iam.user','iam.account','iam.project','iam.accessBinding'])
			AND r.object_id=ANY($6::text[]))
		OR EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE split_part(fga_user,'#',1)=ANY($2::text[]))
		OR EXISTS(SELECT FROM ONLY kaname.resource_mirror WHERE parent_account_id=$3 OR parent_project_id=$4)
		OR EXISTS(SELECT FROM ONLY kaname.resource_registration_scope WHERE account_id=$3 OR project_id=$4)
		OR EXISTS(SELECT FROM ONLY kaname.object_project_binding WHERE project_id=$4)
		OR EXISTS(SELECT FROM ONLY kaname.fga_outbox WHERE payload->>'object'=ANY($2::text[]) OR split_part(payload->>'user','#',1)=ANY($2::text[]))
	`, string(in.UserID), coords, string(in.AccountID), string(in.ProjectID), in.Fresh,
		[]string{string(in.UserID), string(in.AccountID), string(in.ProjectID), string(in.OwnerBindingID), string(in.ProjectBindingID)},
		catalogID, domain.SpeakerAuthenticated, domain.ClusterSingletonID).Scan(&groupMembershipsAbsent, &found)
	if err != nil {
		return false, err
	}
	if found || !groupMembershipsAbsent {
		return false, kaname.ErrSourceUnconfirmed
	}
	return groupMembershipsAbsent, nil
}

// Only an actual still-pending invitation supplies a previously authorized
// membership claim. Activating another membership also changes WhoAmI and
// needs its own proof. Read the physical row, including its membership state.
func personalBootstrapPerson(ctx context.Context, p *resourceParentCapture, in kaname.PersonalBootstrapIntent) (domain.User, error) {
	u := domain.User{ID: in.UserID, AccountID: in.AccountID, Email: in.Email, ExternalID: in.ExternalID, InviteStatus: domain.InviteStatusActive}
	if in.Fresh {
		if in.PreviousAccount != "" {
			return domain.User{}, kaname.ErrSourceUnconfirmed
		}
		return u, captureAbsentInviteObject(ctx, p, string(in.UserID))
	}
	g := inviteHierarchyGrant{}
	ids, err := g.capturePerson(ctx, p, kaname.InviteDecisionIntent{}, inviteIdentityPlan{existing: true, recipient: in.UserID})
	if err != nil {
		return domain.User{}, err
	}
	if !slices.Equal(ids, []string{string(in.PreviousAccount)}) {
		return domain.User{}, kaname.ErrSourceUnconfirmed
	}
	users, err := resourceDecodeRows[struct {
		ID       domain.UserID          `json:"id"`
		Account  domain.AccountID       `json:"account_id"`
		Email    domain.Email           `json:"email"`
		External domain.ExternalSubject `json:"external_id"`
		Status   domain.InviteStatus    `json:"invite_status"`
		Inviter  domain.UserID          `json:"invited_by"`
	}](p.source.entries[resourceSourceKey{kind: resourceSourceIAMObject, typ: "iam.user", id: string(in.UserID)}])
	if err != nil || len(users) != 1 {
		return domain.User{}, kaname.ErrSourceUnconfirmed
	}
	row := users[0]
	if row.ID != in.UserID || row.Email != in.Email || row.Account != in.PreviousAccount || row.Status != domain.InviteStatusPending || row.External != "" {
		return domain.User{}, kaname.ErrSourceUnconfirmed
	}
	members, err := resourceDecodeRows[struct {
		User    domain.UserID    `json:"user_id"`
		Account domain.AccountID `json:"account_id"`
		Inviter domain.UserID    `json:"invited_by"`
		State   string           `json:"state"`
	}](p.source.entries[resourceSourceKey{kind: resourceSourceUserMemberships, typ: "iam.user", id: string(in.UserID)}])
	if err != nil || len(members) != 1 || members[0].User != row.ID || members[0].Account != row.Account || members[0].State != "PENDING" || members[0].Inviter != row.Inviter {
		return domain.User{}, kaname.ErrSourceUnconfirmed
	}
	if row.Inviter == "" {
		if err := requirePersonalBootstrapServiceOrigin(ctx, p.tx, p.source.budget, row.ID, row.Account); err != nil {
			return domain.User{}, err
		}
	}
	u = g.user
	u.AccountID, u.Email, u.InvitedBy, u.InviteStatus = row.Account, row.Email, row.Inviter, row.Status
	return u, nil
}

func requirePersonalBootstrapServiceOrigin(ctx context.Context, tx pgx.Tx, budget *relverdict.AdministrativeReadBudget, userID domain.UserID, accountID domain.AccountID) error {
	// The two scalar queries cover catalog access and the matcher. The matcher
	// also checks enrollment, role login, origin and its three catalog witnesses.
	if err := chargeNativePolicyBudget(budget, 2, 2+ordinaryInviteServiceOriginProbes); err != nil {
		return err
	}
	matches, err := inviteServiceOriginMatches(ctx, tx, userID, accountID)
	if err != nil {
		return err
	}
	if !matches {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

// Even a role without an authored Apply rule must have a matching private
// projection before it can act as a newly minted standing bootstrap role.
func personalBootstrapProtectedProjection(ctx context.Context, tx pgx.Tx, role domain.RoleID, budget *relverdict.AdministrativeReadBudget) error {
	limit := min(budget.RemainingRows()-1, 4096)
	if limit < 2 || budget.RemainingReads() < 4 {
		return kaname.ErrSourceReadLimit
	}
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT kaname.authority_access_label_role_checkpoint_read_v1(r.id,r.xmin::text,r.ctid::text,$2)
	FROM ONLY kaname.roles r WHERE id=$1 AND live`, role, limit).Scan(&raw)
	if err != nil {
		return err
	}
	var result struct {
		Matches *bool `json:"matches"`
		Limited bool  `json:"limited"`
		Rows    int   `json:"rows"`
		Reads   int   `json:"reads"`
	}
	if json.Unmarshal(raw, &result) != nil {
		return kaname.ErrSourceUnconfirmed
	}
	if result.Limited || result.Rows > limit {
		return kaname.ErrSourceReadLimit
	}
	if result.Rows < 1 || result.Reads < 1 || result.Reads > 3 {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, 1+result.Rows, 1+result.Reads); err != nil {
		return err
	}
	if result.Matches == nil || !*result.Matches {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}
