// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package humansession_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

type inviteVerificationStore struct {
	*ecStore
	writer *inviteVerificationWriter
}

func (s *inviteVerificationStore) VerificationWriter(context.Context, domain.UserID) (humansession.VerificationWriter, error) {
	s.opened++
	return s.writer, nil
}

type inviteVerificationWriter struct {
	*ecWriter
	humansession.VerificationLetterWriter
	binding    domain.AccessBindingID
	queued     []domain.AccessBindingID
	enqueueErr error
}

func (w *inviteVerificationWriter) PresentVerificationCode(context.Context, domain.UserID, domain.CodeDigest, time.Time, int) (humansession.PresentedCode, domain.Email, error) {
	w.rec("Present")
	return humansession.CodeMatched, "old@example.test", nil
}

func (w *inviteVerificationWriter) ActivateInviteOnVerification(_ context.Context, pending domain.User) (humansession.InviteActivation, error) {
	w.rec("Activate")
	pending.InviteStatus = domain.InviteStatusActive
	return humansession.InviteActivation{User: pending, OwnerBindingID: w.binding}, nil
}

func (w *inviteVerificationWriter) EnqueueOwnerBindingReconcile(_ context.Context, id domain.AccessBindingID) error {
	w.rec("Enqueue")
	w.queued = append(w.queued, id)
	return w.enqueueErr
}

func (w *inviteVerificationWriter) Rollback(context.Context) error {
	w.rec("Rollback")
	return nil
}

func TestConfirmVerificationQueuesInvitedOwnerBeforeCommit(t *testing.T) {
	const binding domain.AccessBindingID = "ab-invited-owner"
	for _, tc := range []struct {
		name       string
		status     domain.InviteStatus
		binding    domain.AccessBindingID
		enqueueErr error
		wantErr    error
		wantCalls  []string
	}{
		{"invited", domain.InviteStatusPending, binding, nil, nil, []string{"Activate", "Enqueue", "Commit", "Rollback"}},
		{"queue write refused", domain.InviteStatusPending, binding, errors.New("queue write refused"), humansession.ErrStoreUnavailable, []string{"Activate", "Enqueue", "Rollback"}},
		{"missing binding ID", domain.InviteStatusPending, "", nil, humansession.ErrStoreUnavailable, []string{"Activate", "Rollback"}},
		{"already active", domain.InviteStatusActive, binding, nil, nil, []string{"Commit", "Rollback"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, bearer := newECStore(t)
			s.resolved.EmailVerified = false
			s.resolved.User.InviteStatus = tc.status
			w := &inviteVerificationWriter{ecWriter: s.w, binding: tc.binding, enqueueErr: tc.enqueueErr}
			uc, err := humansession.NewConfirmVerificationUseCase(humansession.VerificationDeps{
				Store: &inviteVerificationStore{ecStore: s, writer: w},
				Pace:  ecDeps(s).Pace,
			})
			require.NoError(t, err)
			out, err := uc.Execute(context.Background(), humansession.ConfirmVerificationInput{Bearer: bearer, Code: "123456"})
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.True(t, out.Bearer.IsZero())
				require.False(t, w.committed)
			} else {
				require.NoError(t, err)
				require.False(t, out.Bearer.IsZero())
				require.Equal(t, domain.InviteStatusActive, out.View.User.InviteStatus)
				require.True(t, w.committed)
			}
			require.Equal(t, 1, s.opened)
			require.Equal(t, append([]string{
				"Present", "Mark", "Rotate", "EndOthers:" + domain.RevokeReasonEmailVerified,
				"Audit:" + humansession.AuditEmailVerified,
			}, tc.wantCalls...), w.calls)
			if tc.status == domain.InviteStatusPending && tc.binding != "" {
				require.Equal(t, []domain.AccessBindingID{tc.binding}, w.queued)
			} else {
				require.Empty(t, w.queued)
			}
		})
	}
}
