// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package moduleidentity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"

	"github.com/PRO-Robotech/corelib/grpcsrv"
)

// ContinuationFingerprint binds a previously authenticated decision to the
// exact roster entry, trust domain and issuer roots. It never authenticates
// a caller. Admission must first get the identity from Roster.FromContext.
func (r Roster) ContinuationFingerprint(d grpcsrv.TrustDomain, id Identity) ([32]byte, bool) {
	declared, ok := r.byPair[pairKey(id.Namespace, id.Account)]
	if !d.IsDeclared() || !ok || declared != id || (id.Issuer != "" && len(r.anchors[id.Issuer]) == 0) {
		return [32]byte{}, false
	}
	var roots []string
	for _, raw := range r.anchors[id.Issuer] {
		sum := sha256.Sum256(raw)
		roots = append(roots, hex.EncodeToString(sum[:]))
	}
	sort.Strings(roots)
	data, err := json.Marshal([]any{d.Name(), id, roots})
	if err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(data), true
}
