// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package registrationpolicy хранит общую безопасную форму registration intent.
// Каталог, account gate и native допуск остаются отдельными проверками.
package registrationpolicy

import (
	"strings"

	"github.com/PRO-Robotech/corelib/authz/proxytuple"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ValidateShape используется HTTP/gRPC границей и закрытым PG runner; перенос
// не расширяет прежний набор отношений и не допускает внутренние grant keys.
func ValidateShape(module, subject, relation, object string) error {
	if allowsShape(module, subject, relation, object) {
		return nil
	}
	return status.Error(codes.PermissionDenied, iamerr.ErrPermissionDenied.Error())
}

// CanRegisterParent checks the structural shape of a declared parent pointer,
// without requiring a stored instance. Its caller establishes catalog ownership.
func CanRegisterParent(module, parentType, relation, objectType string) bool {
	return allowsShape(module, parentType+":ref", relation, objectType+":ref")
}

func allowsShape(module, subject, relation, object string) bool {
	if InternalGrantReference(subject) || InternalGrantReference(object) {
		return false
	}
	if module == "" || strings.ContainsAny(module, "* \t\n") {
		return false
	}
	if proxytuple.Hierarchical(proxytuple.Relation(relation)) || proxytuple.IsPublicReadGrant(subject, relation) {
		return proxytuple.ValidateTuple("", subject, relation, object) == nil
	}
	if !relationString(subject) || !relationString(object) || !RelationName(relation) {
		return false
	}
	subjectType, subjectID, _ := strings.Cut(subject, ":")
	if !NamedPointerSubjectType(subjectType) || strings.Contains(subjectID, "*") {
		return false
	}
	objectType, _, _ := strings.Cut(object, ":")
	for _, forbidden := range proxytuple.ForbiddenObjectTypes() {
		if objectType == forbidden {
			return false
		}
	}
	return true
}
func relationString(value string) bool {
	if strings.ContainsAny(value, " \t\n#") {
		return false
	}
	colon := strings.IndexByte(value, ':')
	return colon > 0 && colon < len(value)-1 && strings.IndexByte(value[colon+1:], ':') < 0
}
func InternalGrantReference(reference string) bool {
	typ, _, _ := strings.Cut(reference, ":")
	return typ == "membership" || grantcapability.IsInternalObjectType(typ)
}
func RelationName(name string) bool {
	if name == "" || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for _, c := range name {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}
func NamedPointerSubjectType(typ string) bool {
	if InternalGrantReference(typ) {
		return false
	}
	if typ == "project" {
		return true
	}
	for _, forbidden := range proxytuple.ForbiddenObjectTypes() {
		if typ == forbidden {
			return false
		}
	}
	return typ != "" && !strings.Contains(typ, "*")
}
