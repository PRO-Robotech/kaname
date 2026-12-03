// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Внешний writer намеренно имеет marker, но возвращает независимо выбранный
// порт. Это воспроизводит продвижение метода через embedding: проверять только
// writer недостаточно, иначе raw Insert выдавал бы себя за semantic.
type capabilityPortBoundaryWriter struct {
	Writer
	port ab.WriterIface
}

func (w *capabilityPortBoundaryWriter) AccessBindingsW() ab.WriterIface { return w.port }
func (w *capabilityPortBoundaryWriter) BindingCapabilityVersion() int   { return 1 }

type capabilityPortInsertProbe struct {
	ab.WriterIface
	calls int
	err   error
}

func (w *capabilityPortInsertProbe) Insert(context.Context, domain.AccessBinding) (domain.AccessBinding, error) {
	w.calls++
	return domain.AccessBinding{}, w.err
}

type capabilityPortVersionProbe struct {
	ab.WriterIface
	version int
}

func (w *capabilityPortVersionProbe) BindingCapabilityVersion() int { return w.version }

func TestBindingCapabilityActualPortAndLegacySelection(t *testing.T) {
	for _, tc := range []struct {
		name       string
		capability bool
		marked     bool
		version    int
		wantInsert bool
	}{
		{name: "legacy raw", wantInsert: true},
		{name: "semantic version1", capability: true, marked: true, version: 1, wantInsert: true},
		{name: "outer marker with raw port", capability: true},
		{name: "semantic version0", capability: true, marked: true},
		{name: "semantic unknown version", capability: true, marked: true, version: 2},
		{name: "legacy with semantic port", marked: true, version: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newABFakeRepo("usr_owner", "acc_scope", "", "rol00000000000000001", "viewer", nil)
			probe := &capabilityPortInsertProbe{err: status.Error(codes.Aborted, "вставка достигнута")}
			var port ab.WriterIface = probe
			if tc.marked {
				port = &capabilityPortVersionProbe{WriterIface: port, version: tc.version}
			}
			writer := &capabilityPortBoundaryWriter{
				Writer: &abFakeWriter{abFakeReader: abFakeReader{repo: repo}},
				port:   port,
			}
			_, _, err := (&CreateAccessBindingUseCase{}).writeCreatedBinding(context.Background(), writer,
				domain.AccessBinding{ID: "acb00000000000000001", RoleID: "rol00000000000000001"}, "usr_owner", tc.capability)
			require.Error(t, err)
			if tc.wantInsert {
				require.Equal(t, 1, probe.calls)
				require.Contains(t, err.Error(), "вставка достигнута")
			} else {
				require.Zero(t, probe.calls, "несовместимый порт отвергается до DML")
				require.Equal(t, codes.Unavailable, status.Code(err))
			}
		})
	}
}

type bindingInsertSQLState string

func (bindingInsertSQLState) Error() string      { return "private database detail" }
func (e bindingInsertSQLState) SQLState() string { return string(e) }

func TestBindingCapabilityInsertRetriesOnlyKnownConflicts(t *testing.T) {
	for _, tc := range []struct {
		name       string
		cause      error
		capability bool
		wantMarker bool
	}{
		{"serialization", bindingInsertSQLState("40001"), true, true},
		{"wrapped deadlock", fmt.Errorf("insert: %w", bindingInsertSQLState("40P01")), true, true},
		{"changed classification", fmt.Errorf("private plan: %w", kaname.ErrAuthorityClassificationChanged), true, true},
		{"database denied", bindingInsertSQLState("42501"), true, false},
		{"other transient SQLSTATE", bindingInsertSQLState("55P03"), true, false},
		{"explicit internal", status.Error(codes.Internal, "explicit terminal status"), true, false},
		{"explicit denial", status.Error(codes.PermissionDenied, "denied"), true, false},
		{"existing aborted status", status.Error(codes.Aborted, "already handled"), true, false},
		{"legacy raw conflict", bindingInsertSQLState("40P01"), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newABFakeRepo("usr_owner", "acc_scope", "", "rol00000000000000001", "viewer", nil)
			probe := &capabilityPortInsertProbe{err: tc.cause}
			var port ab.WriterIface = probe
			if tc.capability {
				port = &capabilityPortVersionProbe{WriterIface: probe, version: 1}
			}
			writer := &capabilityPortBoundaryWriter{
				Writer: &abFakeWriter{abFakeReader: abFakeReader{repo: repo}},
				port:   port,
			}
			ctx, diagnosis := kaname.WithBindingCreateFailure(t.Context())
			_, _, err := (&CreateAccessBindingUseCase{}).writeCreatedBinding(ctx, writer,
				domain.AccessBinding{ID: "acb00000000000000001", RoleID: "rol00000000000000001"}, "usr_owner", tc.capability)
			require.Equal(t, 1, probe.calls)
			require.Equal(t, "insert-binding", diagnosis.Stage)
			var marker bindingCreateWriteConflict
			require.Equal(t, tc.wantMarker, errors.As(err, &marker))
			if tc.wantMarker {
				require.ErrorIs(t, err, iamerr.ErrAborted)
				require.NotContains(t, err.Error(), "private")
				if errors.Is(tc.cause, kaname.ErrAuthorityClassificationChanged) {
					require.Equal(t, "authority-classification-changed", diagnosis.Class)
				}
				err = fmt.Errorf("binding decision retry exhausted: %w", errors.Join(iamerr.ErrAborted, err))
			}
			want := shared.MapRepoErr(tc.cause)
			if tc.capability {
				err, want = bindingDecisionError(err), bindingDecisionError(want)
			}
			require.Equal(t, status.Convert(want).Proto(), status.Convert(err).Proto())
		})
	}
}
