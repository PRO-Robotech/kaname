// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestBindingGenerationDeletionDownPreservesOutstandingWitness(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: нужен PostgreSQL")
	}
	db := openP2(t).db
	version, previous := versionsOf(t, "20261130151700_binding_generation_after_deletion.sql")
	require.NoError(t, goose.UpTo(db, ".", version))

	const bindingID = "acbWitnessedGeneration"
	const generation = "238f7cef-cb73-453c-b6e2-b2fed391b51e"
	_, err := db.Exec(`INSERT INTO kaname.authority_access_label_dirty_root(root_type,root_id,generation,new_labels)
		VALUES('iam.accessBinding',$1,$2,'{}')`, bindingID, generation)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO kaname.authority_binding_generation_deletion(root_type,root_id,generation,journal_id)
		VALUES('iam.accessBinding',$1,$2,1)`, bindingID, generation)
	require.NoError(t, err)

	require.ErrorContains(t, goose.DownTo(db, ".", previous), "witnessed binding generations must be drained before rollback")
	var journalID int64
	var installed bool
	require.NoError(t, db.QueryRow(`SELECT journal_id,kaname._authority_full_contract_storage_v3()
		FROM ONLY kaname.authority_binding_generation_deletion WHERE root_type='iam.accessBinding' AND root_id=$1 AND generation=$2`,
		bindingID, generation).Scan(&journalID, &installed))
	require.Equal(t, int64(1), journalID)
	require.True(t, installed)
	current, err := goose.GetDBVersion(db)
	require.NoError(t, err)
	require.Equal(t, version, current)

	_, err = db.Exec(`DELETE FROM ONLY kaname.authority_access_label_dirty_root
		WHERE root_type='iam.accessBinding' AND root_id=$1 AND generation=$2`, bindingID, generation)
	require.NoError(t, err)
	require.NoError(t, goose.DownTo(db, ".", previous))
	require.NoError(t, goose.UpTo(db, ".", version))
	var remaining int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM ONLY kaname.authority_binding_generation_deletion`).Scan(&remaining))
	require.Zero(t, remaining)
}
