// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package scopedpage ties keyset cursors to one authenticated traversal.
package scopedpage

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/PRO-Robotech/corelib/pagetoken"
	corevalidate "github.com/PRO-Robotech/corelib/validate"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

// Inventory continuations never cross methods, including two lists for
// the same user. The prefix also selects the wire format before admission.
const (
	SAKeyPrefix     = "sk1."
	UserTokenPrefix = "ut1."
	AccessKeyPrefix = "ak1."
)

// View includes the selector as requested, even when the login already
// restricts the result to that account. Page size can change between calls.
type View struct {
	Prefix     string
	Login      authzguard.ReadLogin
	Account    domain.AccountID
	Filter     string
	Visibility string
}

func invalid() error {
	return shared.InvalidArg("page_token", "Illegal argument page_token")
}

// Parse the wire format before inspecting caller identity, including on the
// raw int64 transport path. Never narrow the requested page size first.
func Parse(prefix, raw string, size int64) (*pagetoken.Cursor, error) {
	if _, err := corevalidate.PageSize("page_size", size); err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, nil
	}
	rest, ok := strings.CutPrefix(raw, prefix)
	if prefix == "" || !ok || len(raw) > 1024 {
		return nil, invalid()
	}
	tag, body, ok := strings.Cut(rest, ".")
	if !ok || len(tag) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		return nil, invalid()
	}
	digest, err := base64.RawURLEncoding.Strict().DecodeString(tag)
	if err != nil || len(digest) != sha256.Size {
		return nil, invalid()
	}
	c, ok := pagetoken.Decode(body)
	if !ok || c == nil || c.CreatedAt.IsZero() || pagetoken.Encode(*c) != body {
		return nil, invalid()
	}
	return c, nil
}

// Unwrap compares the parsed continuation with the view computed on this
// request's snapshot before handing the inner cursor to a repository.
func (v View) Unwrap(ctx context.Context, raw string, after *pagetoken.Cursor) (string, error) {
	if raw == "" && after == nil {
		return "", nil
	}
	if after == nil || v.Token(ctx, *after) != raw {
		return "", invalid()
	}
	return pagetoken.Encode(*after), nil
}

// Wrap consumes a canonical repository cursor. A malformed response from
// storage must not look like the last page or an invalid client request.
func (v View) Wrap(ctx context.Context, next string) (string, error) {
	if next == "" {
		return "", nil
	}
	c, ok := pagetoken.Decode(next)
	if !ok || c == nil || c.CreatedAt.IsZero() || pagetoken.Encode(*c) != next {
		return "", shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	return v.Token(ctx, *c), nil
}

// Token detects a mismatched continuation. It conveys no authority. The
// caller must still check individual grants and current restrictions.
func (v View) Token(ctx context.Context, c pagetoken.Cursor) string {
	s := v.Login
	body := pagetoken.Encode(c)
	var revision int64
	var modelDigest, catalogID string
	if snap, ok := authzsnapshot.FromContext(ctx); ok {
		revision, modelDigest, catalogID = snap.Revision, snap.Digest, snap.CatalogID
	}
	fields := []any{v.Prefix, s.Subject, s.Session, s.Account, s.Standing, s.ForwardedSubject,
		v.Account, v.Filter, revision, modelDigest, catalogID, v.Visibility, body}
	view, _ := json.Marshal(fields)
	digest := sha256.Sum256(view)
	return v.Prefix + base64.RawURLEncoding.EncodeToString(digest[:]) + "." + body
}
