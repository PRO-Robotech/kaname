// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

const listSubjectsPageTokenPrefix = "ks2."

var ErrListSubjectsPageToken = errors.New("Illegal argument page_token")

// ListSubjectsCursor is a parsed wire continuation. Its position becomes
// usable after checking the context of the current enumeration.
type ListSubjectsCursor struct {
	raw   string
	after string
}

func ParseListSubjectsPageToken(raw string) (*ListSubjectsCursor, error) {
	if raw == "" {
		return &ListSubjectsCursor{}, nil
	}
	rest, found := strings.CutPrefix(raw, listSubjectsPageTokenPrefix)
	tag, body, split := strings.Cut(rest, ".")
	if !found || !split || len(raw) > 1024 || len(tag) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		return nil, ErrListSubjectsPageToken
	}
	digest, err := base64.RawURLEncoding.Strict().DecodeString(tag)
	if err != nil || len(digest) != sha256.Size || base64.RawURLEncoding.EncodeToString(digest) != tag {
		return nil, ErrListSubjectsPageToken
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(body)
	after := string(key)
	if err != nil || !validSubjectPosition(after) || base64.RawURLEncoding.EncodeToString(key) != body {
		return nil, ErrListSubjectsPageToken
	}
	return &ListSubjectsCursor{raw: raw, after: after}, nil
}

func validSubjectPosition(after string) bool {
	return after != "" && utf8.ValidString(after) && !strings.ContainsRune(after, 0)
}

type listSubjectsPage struct {
	request    ListSubjectsRequest
	login      authzguard.ReadLogin
	scope      TargetScope
	visibility string
}

func (p listSubjectsPage) token(ctx context.Context, after string) string {
	var revision int64
	var digest, catalogID string
	if snap, ok := authzsnapshot.FromContext(ctx); ok {
		revision, digest, catalogID = snap.Revision, snap.Digest, snap.CatalogID
	}
	req := p.request
	fields := []any{listSubjectsPageTokenPrefix, "ListSubjects", p.login, req.ModulePeerID,
		req.ResourceType, req.ResourceID, req.Action, req.SubjectTypeFilter, p.scope,
		revision, digest, catalogID, p.visibility, after}
	data, _ := json.Marshal(fields)
	tag := sha256.Sum256(data)
	return listSubjectsPageTokenPrefix + base64.RawURLEncoding.EncodeToString(tag[:]) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(after))
}

func (p listSubjectsPage) unwrap(ctx context.Context) (string, error) {
	cursor := p.request.Cursor
	if cursor == nil {
		return p.request.PageToken, nil
	}
	if cursor.raw == "" {
		return "", nil
	}
	if p.token(ctx, cursor.after) != cursor.raw {
		return "", ErrListSubjectsPageToken
	}
	return cursor.after, nil
}

func (p listSubjectsPage) wrap(ctx context.Context, next string) (string, error) {
	if next == "" || p.request.Cursor == nil {
		return next, nil
	}
	if !validSubjectPosition(next) {
		return "", iamerr.ErrUnavailable
	}
	token := p.token(ctx, next)
	if len(token) > 1024 {
		return "", iamerr.ErrUnavailable
	}
	return token, nil
}
