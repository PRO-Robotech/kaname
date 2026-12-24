// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
)

type projectGetKey struct{}

type projectReadBinding struct {
	decisions                    *PrimaryAccountDecisions
	id                           domain.ProjectID
	pin                          *authzsnapshot.Snapshot
	subject, session, credential string
	origin                       callerorigin.Origin
	verified                     bool
}

func projectBinding(ctx context.Context, r *PrimaryAccountDecisions, id domain.ProjectID) projectReadBinding {
	b := projectReadBinding{decisions: r, id: id}
	b.pin, _ = authzsnapshot.FromContext(ctx)
	b.subject, _ = authzguard.PrincipalSubject(ctx)
	b.origin, _ = callerorigin.From(ctx)
	b.session, _ = callerorigin.SessionIDFrom(ctx)
	b.credential, _ = callerorigin.CredentialIDFrom(ctx)
	_, b.verified = authzguard.VerifiedPublicPrincipal(ctx)
	return b
}

// Only the synchronous Project.Get door and handler share this transaction.
// It opens inside the normal decision timeout, after the request form checks.
// A second RPC, a page or a write cannot borrow the reader.
type projectGet struct {
	projectReadBinding
	started   atomic.Bool
	available atomic.Pointer[publicReader]
	reader    *publicReader
}

func (p *projectGet) matches(ctx context.Context, r *PrimaryAccountDecisions, id domain.ProjectID) bool {
	return p.subject != "" && p.projectReadBinding == projectBinding(ctx, r, id)
}

func (r *PrimaryAccountDecisions) WithProjectGet(ctx context.Context, id domain.ProjectID, call func(context.Context) (any, error)) (res any, err error) {
	p := &projectGet{projectReadBinding: projectBinding(ctx, r, id)}
	defer func() {
		p.started.Store(true)
		p.available.Store(nil)
		if p.reader != nil && rollbackInstallation(ctx, p.reader.tx) != nil {
			res, err = nil, authzguard.AuthzBackendUnavailable()
		}
	}()
	return call(context.WithValue(ctx, projectGetKey{}, p))
}

func (p *projectGet) decide(ctx context.Context, read func(authzguard.RelationChecker, bool) (bool, error)) (bool, error) {
	if !p.started.CompareAndSwap(false, true) {
		return false, iamerr.ErrUnavailable
	}
	d, at, err := p.decisions.beginRead(ctx)
	if err != nil {
		return false, err
	}
	p.reader = &publicReader{readTx: &readTx{tx: d.tx, view: true}, Client: d.Client}
	targets := []service.ResourceRef{{Type: "project", ID: string(p.id)}}
	var allowed bool
	err = d.readScopes(ctx, at, targets, func(reader service.DecisionReader, _ time.Time, active []bool) error {
		var e error
		allowed, e = read(reader, active[0])
		return e
	})
	if err != nil || !allowed {
		return false, err
	}
	p.available.Store(p.reader)
	return true, nil
}

func (v *publicViews) OpenProjectSnapshot(ctx context.Context, id domain.ProjectID) (kaname.ResourceSnapshot, error) {
	p, _ := ctx.Value(projectGetKey{}).(*projectGet)
	if p == nil {
		return v.OpenResourceSnapshot(ctx)
	}
	if !p.matches(ctx, v.decisions, id) || ctx.Err() != nil {
		return nil, iamerr.ErrUnavailable
	}
	reader := p.available.Swap(nil)
	if reader == nil {
		return nil, iamerr.ErrUnavailable
	}
	return borrowedProjectReader{reader}, nil
}

type borrowedProjectReader struct{ *publicReader }

func (borrowedProjectReader) Commit(context.Context) error   { return iamerr.ErrUnavailable }
func (borrowedProjectReader) Rollback(context.Context) error { return nil }
