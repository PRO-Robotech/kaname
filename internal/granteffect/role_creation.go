// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"encoding/json"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// AncestorProofImage encodes the hierarchy traversed by Direct and Binding.
// Returning owned bytes keeps the compiler's captured nodes immutable.
func (s *AccountChildCreationEffects) AncestorProofImage() (json.RawMessage, error) {
	if s == nil || s.compiler == nil || s.rootType == "" || len(s.nodes) == 0 {
		return nil, errors.New("invalid account child creation hierarchy")
	}
	return json.Marshal(struct {
		RootType string
		Nodes    map[string]domain.MirrorObject
	}{s.rootType, s.nodes})
}

// PrepareAccountRoleCreation describes the account pointer emitted by a new
// account-scoped custom role. Project-scoped roles never emit this pointer.
// The caller must hold role absence, both ancestor images and their sources.
func (b *Bundle) PrepareAccountRoleCreation(role domain.Role, account domain.Account, cluster domain.ClusterID) (*AccountChildCreationEffects, error) {
	if _, err := b.PrepareRoleSelectorMutation(nil, role); err != nil {
		return nil, err
	}
	if role.AccountID == "" || role.AccountID != account.ID || !materializedToken(string(account.ID)) ||
		cluster.Validate() != nil || account.Labels == nil || account.AccessLabels == nil ||
		account.Labels.Validate() != nil || account.AccessLabels.Validate() != nil {
		return nil, errors.New("invalid native account role creation image")
	}
	const model = "iam_role"
	root := domain.MirrorObject{ObjectType: "iam.role", ObjectID: string(role.ID),
		Labels: groupCreationLabels(role.Labels), AccessLabels: groupCreationLabels(role.AccessLabels)}
	nodes, ok := b.compiler.nativeAccountChildCreationNodes(model, root, account, cluster)
	if !ok {
		return nil, errors.New("role creation hierarchy differs from held model and catalog")
	}
	for _, node := range nodes {
		if !initialRegistrationLabelsValid(node) {
			return nil, errors.New("invalid held role creation labels")
		}
	}
	return &AccountChildCreationEffects{rootType: model, compiler: b.compiler, nodes: nodes}, nil
}
