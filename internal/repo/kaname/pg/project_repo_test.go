// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/stretchr/testify/require"
)

func TestProjectInsertRejectsAccessLabelsBeforeSQL(t *testing.T) {
	writer := &projectWriter{}
	project := domain.Project{ID: "prj-new-------------", AccountID: "acc-a---------------", Name: "new-project",
		Labels: domain.Labels{"team": "red"}, AccessLabels: domain.Labels{"team": "blue"}}
	created, err := writer.Insert(t.Context(), project)
	require.ErrorIs(t, err, iamerr.ErrInvalidArg)
	require.Empty(t, created)
}
