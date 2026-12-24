// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/dto"
	_ "github.com/PRO-Robotech/kaname/internal/dto/toproto"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestGroupOperationResultMatchesGoMapper(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx, pool, storage := authorityTestDB(t)
	_, account := kac127SeedUserAndAccount(t, ctx, pool, "group-wire")
	for _, tc := range []struct {
		name, description string
		created           time.Time
		labels, protected domain.Labels
	}{
		{
			name: "populated", description: strings.Repeat("описание ", 25),
			created:   time.Date(2026, 12, 24, 5, 50, 0, 987654000, time.FixedZone("fixture", 3600)),
			labels:    domain.Labels{"wide": domain.LabelVal(strings.Repeat("界", 48)), "empty": ""},
			protected: domain.Labels{"scope": "internal", "empty": ""},
		},
		{name: "before-epoch", created: time.Unix(-1, 987654000).UTC()},
		{name: "unix-zero", created: time.Unix(0, 123456000).UTC()},
		{name: "go-zero"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := domain.GroupID(ids.NewID(domain.PrefixGroup))
			labels := tc.labels
			if labels == nil {
				labels = domain.Labels{}
			}
			storedLabels, err := json.Marshal(labels)
			require.NoError(t, err)
			_, err = pool.Exec(ctx, `INSERT INTO kaname.groups(id,account_id,name,description,labels,created_at)
 VALUES ($1,$2,$3,$4,$5::jsonb,$6)`, id, account, tc.name, tc.description, storedLabels, tc.created)
			require.NoError(t, err)

			reader, err := storage.Reader(ctx)
			require.NoError(t, err)
			row, err := reader.Groups().Get(ctx, id)
			rollbackErr := reader.Rollback(ctx)
			require.NoError(t, err)
			require.NoError(t, rollbackErr)
			protected := tc.protected
			if protected == nil {
				protected = domain.Labels{}
			}
			protectedLabels, err := json.Marshal(protected)
			require.NoError(t, err)
			row.AccessLabels = protected
			var want *iamv1.Group
			require.NoError(t, dto.Transfer(dto.FromTo(row, &want)))

			// Use a typed image of the persisted row with the test's protected
			// labels, so this encoder probe needs no protected-write authority.
			var data []byte
			require.NoError(t, pool.QueryRow(ctx, `SELECT kaname_history.group_operation_result(
 jsonb_populate_record(g,jsonb_build_object('access_labels',$2::jsonb)))
 FROM ONLY kaname.groups g WHERE g.id=$1`, id, protectedLabels).Scan(&data))
			var got iamv1.Group
			require.NoError(t, proto.Unmarshal(data, &got))
			require.True(t, proto.Equal(want, &got), "SQL Group differs from the Go mapper\nwant %s\ngot  %s", want, &got)
			canonical, err := (proto.MarshalOptions{Deterministic: true}).Marshal(want)
			require.NoError(t, err)
			require.Equal(t, canonical, data)
		})
	}

	var private bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT NOT EXISTS (
 SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
 WHERE p.oid='kaname_history.group_operation_result(kaname.groups)'::regprocedure AND a.grantee<>p.proowner
)`).Scan(&private))
	require.True(t, private)
}
