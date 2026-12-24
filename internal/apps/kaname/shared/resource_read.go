// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// ResourceRead binds the configured ports for one request. A nested reader
// borrows the snapshot, so releasing it cannot end the enclosing page read.
type ResourceRead struct {
	Repo      kaname.Repository
	Relations clients.RelationStore
	Queries   clients.RelationQueries
	snapshot  kaname.ResourceSnapshot
}

func OpenResourceRead(ctx context.Context, repo kaname.Repository, relations clients.RelationStore, queries clients.RelationQueries) (ResourceRead, error) {
	v := ResourceRead{Repo: repo, Relations: relations, Queries: queries}
	source, ok := repo.(interface {
		OpenResourceSnapshot(context.Context) (kaname.ResourceSnapshot, error)
	})
	if !ok {
		return v, nil
	}
	rd, err := source.OpenResourceSnapshot(ctx)
	return v.bind(rd, err)
}

// OpenProjectRead lets the named point read borrow its admission snapshot.
// Direct calls without a door still open an independent primary snapshot.
func OpenProjectRead(ctx context.Context, repo kaname.Repository, relations clients.RelationStore, id domain.ProjectID) (ResourceRead, error) {
	source, ok := repo.(interface {
		OpenProjectSnapshot(context.Context, domain.ProjectID) (kaname.ResourceSnapshot, error)
	})
	if !ok {
		return OpenResourceRead(ctx, repo, relations, nil)
	}
	return (ResourceRead{Repo: repo, Relations: relations}).bind(source.OpenProjectSnapshot(ctx, id))
}

func (v ResourceRead) bind(rd kaname.ResourceSnapshot, err error) (ResourceRead, error) {
	if err != nil {
		return ResourceRead{}, MapRepoErr(err)
	}
	v.snapshot = rd
	v.Repo = BorrowReader(rd)
	if v.Relations != nil {
		v.Relations = rd
	}
	if v.Queries != nil {
		v.Queries = rd
	}
	return v, nil
}

// OperationSessions exposes only the binding reader on the open snapshot.
// Missing support never falls back to another transaction.
func (v ResourceRead) OperationSessions() kaname.OperationSessions {
	sessions, _ := v.snapshot.(kaname.OperationSessions)
	return sessions
}

// PageVisibility uses the snapshot even for an owner check without a
// relation port. A missing stamp on an opened snapshot is a read failure.
func (v ResourceRead) PageVisibility(ctx context.Context, account domain.AccountID, kind string, accounts, objects []string, unrestricted bool) (string, error) {
	if v.snapshot == nil {
		return "", nil
	}
	source, ok := v.snapshot.(interface {
		ResourceVisibility(context.Context, domain.AccountID, string, []string, []string, bool) (string, error)
	})
	if !ok {
		return "", MapRepoErr(iamerr.ErrUnavailable)
	}
	stamp, err := source.ResourceVisibility(ctx, account, kind, accounts, objects, unrestricted)
	if err != nil || stamp == "" {
		return "", MapRepoErr(iamerr.ErrUnavailable)
	}
	return stamp, nil
}

func (v ResourceRead) Close(ctx context.Context) {
	if v.snapshot != nil {
		_ = v.snapshot.Rollback(ctx)
	}
}

// BorrowReader allows nested reads without closing the caller's snapshot.
func BorrowReader(rd kaname.Reader) kaname.Repository { return borrowedRepo{rd} }

type borrowedRepo struct{ rd kaname.Reader }

func (r borrowedRepo) Reader(context.Context) (kaname.Reader, error) {
	return borrowedReader{r.rd}, nil
}
func (borrowedRepo) Writer(context.Context) (kaname.Writer, error) { return nil, iamerr.ErrUnavailable }
func (borrowedRepo) Close()                                        {}

type borrowedReader struct{ kaname.Reader }

func (borrowedReader) Commit(context.Context) error   { return nil }
func (borrowedReader) Rollback(context.Context) error { return nil }
