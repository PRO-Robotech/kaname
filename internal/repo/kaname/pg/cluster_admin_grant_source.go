// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

// GrantAdmin requires the direct, current system grant. An ordinary role can
// confer the method authority through the same native relation.
func (s *nativeAdministrativeSources) verifyClusterAdminGrant(ctx context.Context, f relverdict.AdministrativeFact, budget *relverdict.AdministrativeReadBudget) (bool, error) {
	if f.ObjectType != "cluster" || f.ObjectID != domain.ClusterSingletonID || f.Relation != "system_admin" ||
		f.QuestionObjectType != f.ObjectType || f.QuestionObjectID != f.ObjectID || f.QuestionRelation != f.Relation ||
		f.Subject != f.QuestionSubject || f.ConditionName != "" || len(f.ConditionParameters) != 0 {
		return false, nil
	}
	typ, id, ok := strings.Cut(f.Subject, ":")
	if !ok || id == "" || (typ != "user" && typ != "service_account") {
		return false, nil
	}
	if err := budget.Charge(2, 1); err != nil {
		return false, err
	}
	var clusterExists, granted bool
	err := s.transaction().QueryRow(ctx, `SELECT
		EXISTS (SELECT FROM ONLY kaname.clusters WHERE id=$1),
		EXISTS (SELECT FROM ONLY kaname.cluster_admin_grants
			WHERE cluster_id=$1 AND subject_type=$2 AND subject_id=$3
			AND (granted_until IS NULL OR (isfinite(granted_until) AND granted_until>$4)))`,
		domain.ClusterSingletonID, typ, id, s.decisionAt()).Scan(&clusterExists, &granted)
	if err != nil || !clusterExists || granted {
		return clusterExists && granted, err
	}

	// The ledger locates a scope-level holder. The binding and its normalized
	// recipient supply the current grant, checked at the preflight clock.
	if err = budget.Charge(0, 1); err != nil {
		return false, err
	}
	maximum := budget.RemainingRows() / 3
	var candidates int
	err = s.transaction().QueryRow(ctx, `WITH holders AS MATERIALIZED (
		SELECT binding_id FROM ONLY kaname.access_binding_emitted_tuples
		WHERE fga_user=$1 AND relation='system_admin' AND object='cluster:'||$2
		AND member_object_type='' AND member_object_id='' LIMIT $7
	)
	SELECT count(*),coalesce(bool_or(EXISTS (
		SELECT FROM ONLY kaname.access_bindings b
		JOIN ONLY kaname.access_binding_subjects s ON s.binding_id=b.id
		WHERE b.id=h.binding_id AND b.status='ACTIVE' AND b.revoked_at IS NULL
		AND (b.expires_at IS NULL OR (isfinite(b.expires_at) AND b.expires_at>$5))
		AND b.role_id IS NULL AND b.is_system AND b.granted_relation='system_admin'
		AND b.scope=$6 AND b.resource_type='cluster' AND b.resource_id=$2
		AND b.target='{"allInScope":true}'::jsonb
		AND s.subject_type=$3 AND s.subject_id=$4 AND s.resource_type='cluster' AND s.resource_id=$2
	)),false) FROM holders h`, f.Subject, domain.ClusterSingletonID,
		typ, id, s.decisionAt(), int16(domain.ScopeCluster), maximum+1).Scan(&candidates, &granted)
	if err != nil {
		return false, err
	}
	if err = budget.Charge(candidates*3, 0); err != nil {
		return false, err
	}
	return granted, nil
}
