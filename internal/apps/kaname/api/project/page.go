// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package project

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/PRO-Robotech/corelib/pagetoken"
	corevalidate "github.com/PRO-Robotech/corelib/validate"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
)

// Project cursors describe one traversal. A changed page size can resume at
// the same boundary. A different subject, login, account or filter starts a
// new traversal. Authorization is evaluated on a fresh snapshot on every page.
const projectPagePrefix = "pv1."

func invalidProjectPage() error {
	return shared.InvalidArg("page_token", "Illegal argument page_token")
}

// Parse the wire format before inspecting caller identity, including on the
// raw int64 transport path. Never narrow the requested page size first.
func parseProjectPage(raw string, size int64) (*pagetoken.Cursor, error) {
	if _, err := corevalidate.PageSize("page_size", size); err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, nil
	}
	rest, ok := strings.CutPrefix(raw, projectPagePrefix)
	if !ok || len(raw) > 1024 {
		return nil, invalidProjectPage()
	}
	tag, body, ok := strings.Cut(rest, ".")
	if !ok || len(tag) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		return nil, invalidProjectPage()
	}
	digest, err := base64.RawURLEncoding.Strict().DecodeString(tag)
	if err != nil || len(digest) != sha256.Size {
		return nil, invalidProjectPage()
	}
	c, ok := pagetoken.Decode(body)
	if !ok || c == nil || c.CreatedAt.IsZero() || pagetoken.Encode(*c) != body {
		return nil, invalidProjectPage()
	}
	return c, nil
}

// As in operation history, this digest detects a mismatched continuation.
// It carries no grant. In particular AccountID is a selection parameter.
// A publication is identified by the same fields as the read snapshot.
// Refreshing its confirmation time does not change it. Individual grants
// and account state are evaluated afresh, even on a compatible continuation.
func (s projectReadScope) pageToken(ctx context.Context, f project.ListFilter, c pagetoken.Cursor) string {
	body := pagetoken.Encode(c)
	var revision int64
	var modelDigest, catalogID string
	if snap, ok := authzsnapshot.FromContext(ctx); ok {
		revision, modelDigest, catalogID = snap.Revision, snap.Digest, snap.CatalogID
	}
	view, _ := json.Marshal([]any{projectPagePrefix, s.subject, s.session, s.account,
		s.standing, s.forwardedSubject, f.AccountID, f.Filter, revision, modelDigest, catalogID, body})
	digest := sha256.Sum256(view)
	return projectPagePrefix + base64.RawURLEncoding.EncodeToString(digest[:]) + "." + body
}
