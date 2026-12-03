// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"errors"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

const serviceAccountCreationType = "iam_service_account"

// ServiceAccountCreationEffects specializes one held source at a time for a
// native service account INSERT. The writer proves OLD absence, holds the
// ancestor images, and enumerates and checks every affected recipient.
type ServiceAccountCreationEffects = AccountChildCreationEffects

// AccountChildCreationEffects specializes grants at a newly created object with
// exactly one native account pointer and its confirmed account-to-cluster path.
type AccountChildCreationEffects struct {
	rootType    string
	compiler    *Compiler
	nodes       map[string]domain.MirrorObject
	absentPaths map[string]bool
}

// PrepareServiceAccountCreation accepts the exact prospective row, including
// both label maps and the typed creator, and the held account and cluster path.
func (b *Bundle) PrepareServiceAccountCreation(sa domain.ServiceAccount, account domain.Account, accountCluster domain.ClusterID) (*ServiceAccountCreationEffects, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	invalid := errors.New("invalid native service account creation image")
	if !metadataServiceAccountID.MatchString(string(sa.ID)) || sa.AccountID != account.ID ||
		domain.ScopeAccount.ValidateAgainst("account", string(account.ID)) != nil || !materializedToken(string(account.ID)) ||
		accountCluster.Validate() != nil || account.Labels == nil || account.AccessLabels == nil ||
		(sa.CreatedBy.Type != domain.SubjectTypeUser && sa.CreatedBy.Type != domain.SubjectTypeServiceAccount) ||
		sa.CreatedBy.Validate() != nil || !materializedToken(string(sa.CreatedBy.ID)) ||
		sa.Labels.Validate() != nil || sa.AccessLabels.Validate() != nil ||
		account.Labels.Validate() != nil || account.AccessLabels.Validate() != nil {
		return nil, invalid
	}
	root := domain.MirrorObject{ObjectType: "iam.serviceAccount", ObjectID: string(sa.ID),
		Labels: groupCreationLabels(sa.Labels), AccessLabels: groupCreationLabels(sa.AccessLabels),
		CreatedBy: domain.FGASubjectRef(string(sa.CreatedBy.Type), string(sa.CreatedBy.ID))}
	nodes, ok := b.compiler.nativeAccountChildCreationNodes(serviceAccountCreationType, root, account, accountCluster)
	if !ok {
		return nil, errors.New("service account creation hierarchy differs from the held model and catalog")
	}
	for _, node := range nodes {
		if !initialRegistrationLabelsValid(node) {
			return nil, invalid
		}
	}
	return &ServiceAccountCreationEffects{rootType: serviceAccountCreationType, compiler: b.compiler, nodes: nodes}, nil
}

// Binding computes OLD-empty -> NEW for a typed recipient in the binding's
// complete held subject set. The caller invokes it for each recipient.
func (s *AccountChildCreationEffects) Binding(binding Binding) MetadataDelta {
	if s == nil || s.compiler == nil {
		return MetadataDelta{}
	}
	if len(binding.Subjects) == 0 {
		return s.compiler.initialRegistrationFailure("binding recipient census omitted")
	}
	if len(binding.Subjects) > domain.MaxSubjectsPerBinding {
		return s.compiler.initialRegistrationFailure("too many creation binding subjects")
	}
	for _, recipient := range binding.Subjects {
		if !materializedToken(string(recipient.ID)) {
			return s.compiler.initialRegistrationFailure("invalid creation binding subject")
		}
	}
	// Retain both the object selector and the scope-self producer of the
	// platform wildcard. The latter can reach the new object through account.
	source := s.compiler.compileBinding(binding, nil, s.nodes[""].ObjectType)
	return s.compiler.specializeObject(source, s.rootType, s.nodes, s.absentPaths)
}

// StandingServiceAccountBinding compiles an existing binding over all service
// accounts in its scope, before restricting it to the prospective child.
func (s *AccountChildCreationEffects) StandingServiceAccountBinding(binding Binding) Set {
	if s == nil || s.compiler == nil || s.rootType != serviceAccountCreationType {
		return Set{}
	}
	return s.compiler.compileBinding(binding, nil, s.nodes[""].ObjectType)
}

// Direct computes OLD-empty -> NEW for a held direct fact on the new object,
// its actual owner account, or that account's cluster.
func (s *AccountChildCreationEffects) Direct(source Direct) MetadataDelta {
	if s == nil || s.compiler == nil {
		return MetadataDelta{}
	}
	if !materializedToken(string(source.Recipient.ID)) {
		return s.compiler.initialRegistrationFailure("invalid creation direct recipient")
	}
	if !s.compiler.nativeAccountChildCreationCoordinate(source, s.nodes) {
		return s.compiler.initialRegistrationFailure("direct source is outside the held creation coordinates")
	}
	return s.compiler.specializeObject(s.compiler.CompileDirect(source), s.rootType, s.nodes, s.absentPaths)
}
