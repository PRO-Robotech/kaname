// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/target_members"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestBindingTimerRecordsOnlyAllowlistedErrorCategories(t *testing.T) {
	const private = "private-binding-or-error-detail"
	pgError := func(code string) error {
		return &pgconn.PgError{Code: code, Message: private, Detail: private}
	}
	for _, tc := range []struct {
		name              string
		err               error
		conflict, failure string
	}{
		{name: "success"},
		{name: "snapshot", err: kaname.ErrBindingStageEpochChanged, conflict: "snapshot"},
		{name: "unconfirmed_rollback", err: preparedEntryFailure(kaname.ErrBindingStageEpochChanged, pgError("40001")), failure: "cleanup"},
		{name: "scope", err: kaname.ErrAuthorityClassificationChanged, conflict: "scope"},
		{name: "clock", err: target_members.ErrMemberClockConflict, conflict: "clock"},
		{name: "serialization", err: pgError("40001"), conflict: "40001"},
		{name: "deadlock", err: pgError("40P01"), conflict: "40P01"},
		{name: "limits", err: pgError("54000"), failure: "54000"},
		{name: "lock", err: pgError("55P03"), failure: "55P03"},
		{name: "database_cancel", err: pgError("57014"), failure: "57014"},
		{name: "privilege", err: pgError("42501"), failure: "42501"},
		{name: "argument", err: pgError("22023"), failure: "22023"},
		{name: "duplicate", err: pgError("23505"), failure: "23505"},
		{name: "deadline", err: context.DeadlineExceeded, failure: "deadline"},
		{name: "unknown_state", err: pgError(private), failure: "other"},
		{name: "arbitrary_error", err: errors.New(private), failure: "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observation := &seed.BindingObservation{}
			ctx := seed.WithBindingClaim(context.Background(), seed.BindingClaim{Observation: observation})
			timer := newBindingTimer(ctx, "snapshot")
			err := tc.err
			if err != nil {
				err = fmt.Errorf("%s: %w", private, err)
			}
			timer.finish(err)
			require.Len(t, observation.Attempts, 1)
			require.Equal(t, tc.conflict, observation.Attempts[0].Conflict)
			require.Equal(t, tc.failure, observation.Attempts[0].Failure)
			payload, err := json.Marshal(observation)
			require.NoError(t, err)
			require.NotContains(t, string(payload), private)
		})
	}
}
