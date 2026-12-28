// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"strings"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
)

const iamOperationTypePrefix = "type.googleapis.com/kaname.cloud.iam.v1."

const archivedInviteType = iamOperationTypePrefix + "InviteUserMetadata"

// Only entries reviewed here may label an action. The service and result
// columns are checked against the RPC descriptors. The internal and public
// cluster routes intentionally share the same metadata and response types.
type operationKind struct {
	action, response, service, secondService string
}

var operationKinds = map[string]operationKind{
	"CreateAccessBindingMetadata":           {action: "Create", response: "AccessBinding", service: "AccessBindingService"},
	"DeleteAccessBindingMetadata":           {action: "Delete", response: "google.protobuf.Empty", service: "AccessBindingService"},
	"UpdateAccessBindingMetadata":           {action: "Update", response: "AccessBinding", service: "AccessBindingService"},
	"RevokeAccessBindingMetadata":           {action: "Revoke", response: "AccessBinding", service: "AccessBindingService"},
	"RegisterAccessKeyMetadata":             {action: "FinishRegistration", response: "RegisterAccessKeyResponse", service: "AccessKeyService"},
	"RevokeAccessKeyMetadata":               {action: "Revoke", response: "RevokeAccessKeyResponse", service: "AccessKeyService"},
	"CreateAccountMetadata":                 {action: "Create", response: "Account", service: "AccountService"},
	"UpdateAccountMetadata":                 {action: "Update", response: "Account", service: "AccountService"},
	"SuspendAccountMetadata":                {action: "Suspend", response: "google.protobuf.Empty", service: "AccountService"},
	"ResumeAccountMetadata":                 {action: "Resume", response: "google.protobuf.Empty", service: "AccountService"},
	"DeleteAccountMetadata":                 {action: "Delete", response: "google.protobuf.Empty", service: "AccountService"},
	"ApplyCatalogPublicationMetadata":       {action: "ApplyPublication", response: "ApplyCatalogPublicationResponse", service: "CatalogPublicationService"},
	"GrantClusterAdminMetadata":             {action: "GrantAdmin", response: "ClusterAdminGrant", service: "ClusterService", secondService: "InternalClusterService"},
	"RevokeClusterAdminMetadata":            {action: "RevokeAdmin", response: "ClusterAdminGrant", service: "ClusterService", secondService: "InternalClusterService"},
	"CreateGrantDelegationMetadata":         {action: "Create", response: "GrantDelegation", service: "GrantDelegationService"},
	"UpdateGrantDelegationMetadata":         {action: "Update", response: "GrantDelegation", service: "GrantDelegationService"},
	"RevokeGrantDelegationMetadata":         {action: "Revoke", response: "GrantDelegation", service: "GrantDelegationService"},
	"CreateGroupMetadata":                   {action: "Create", response: "Group", service: "GroupService"},
	"UpdateGroupMetadata":                   {action: "Update", response: "Group", service: "GroupService"},
	"DeleteGroupMetadata":                   {action: "Delete", response: "google.protobuf.Empty", service: "GroupService"},
	"AddGroupMemberMetadata":                {action: "AddMember", response: "google.protobuf.Empty", service: "GroupService"},
	"RemoveGroupMemberMetadata":             {action: "RemoveMember", response: "google.protobuf.Empty", service: "GroupService"},
	"CreateIdentityProviderMetadata":        {action: "Create", response: "IdentityProvider", service: "IdentityProviderService"},
	"PrepareIdentityProviderPolicyMetadata": {action: "PreparePolicy", response: "IdentityProvider", service: "IdentityProviderService"},
	"RevokeIdentityProviderKeyMetadata":     {action: "RevokeKey", response: "IdentityProvider", service: "IdentityProviderService"},
	"UpdateIdentityProviderConfigMetadata":  {action: "UpdateConfig", response: "IdentityProvider", service: "IdentityProviderService"},
	"EnableIdentityProviderMetadata":        {action: "Enable", response: "IdentityProvider", service: "IdentityProviderService"},
	"DisableIdentityProviderMetadata":       {action: "Disable", response: "IdentityProvider", service: "IdentityProviderService"},
	"RetireIdentityProviderMetadata":        {action: "Retire", response: "IdentityProvider", service: "IdentityProviderService"},
	"ForceLogoutMetadata":                   {action: "ForceLogout", response: "ForceLogoutResult", service: "InternalIAMService"},
	"CreateInteractiveClientMetadata":       {action: "Create", response: "CreateInteractiveClientResponse", service: "InternalInteractiveClientService"},
	"UpdateInteractiveClientMetadata":       {action: "Update", response: "InteractiveClient", service: "InternalInteractiveClientService"},
	"DeleteInteractiveClientMetadata":       {action: "Delete", response: "InteractiveClient", service: "InternalInteractiveClientService"},
	"ApplyModuleMetadata":                   {action: "Apply", response: "ApplyModuleResponse", service: "InternalModuleService"},
	"CreateMembershipMetadata":              {action: "Create", response: "Membership", service: "MembershipService"},
	"CreateProjectMetadata":                 {action: "Create", response: "Project", service: "ProjectService"},
	"UpdateProjectMetadata":                 {action: "Update", response: "Project", service: "ProjectService"},
	"DeleteProjectMetadata":                 {action: "Delete", response: "google.protobuf.Empty", service: "ProjectService"},
	"UpdateResourceMetadataMetadata":        {action: "Update", response: "ResourceMetadata", service: "ResourceMetadataService"},
	"CreateRoleMetadata":                    {action: "Create", response: "Role", service: "RoleService"},
	"UpdateRoleMetadata":                    {action: "Update", response: "Role", service: "RoleService"},
	"DeleteRoleMetadata":                    {action: "Delete", response: "google.protobuf.Empty", service: "RoleService"},
	"IssueSAKeyMetadata":                    {action: "Issue", response: "IssueSAKeyResponse", service: "SAKeyService"},
	"RevokeSAKeyMetadata":                   {action: "Revoke", response: "RevokeSAKeyResponse", service: "SAKeyService"},
	"CreateServiceAccountMetadata":          {action: "Create", response: "ServiceAccount", service: "ServiceAccountService"},
	"UpdateServiceAccountMetadata":          {action: "Update", response: "ServiceAccount", service: "ServiceAccountService"},
	"DeleteServiceAccountMetadata":          {action: "Delete", response: "google.protobuf.Empty", service: "ServiceAccountService"},
	"DisableServiceAccountMetadata":         {action: "Disable", response: "ServiceAccount", service: "ServiceAccountService"},
	"EnableServiceAccountMetadata":          {action: "Enable", response: "ServiceAccount", service: "ServiceAccountService"},
	"RevokeMetadata":                        {action: "Revoke", response: "SessionRevocation", service: "InternalSessionRevocationsService"},
	"ResendInviteMetadata":                  {action: "ResendInvite", response: "User", service: "UserService"},
	"UpdateUserMetadata":                    {action: "Update", response: "User", service: "UserService"},
	"DeleteUserMetadata":                    {action: "Delete", response: "google.protobuf.Empty", service: "UserService"},
	"RemoveUserFromAccountMetadata":         {action: "RemoveFromAccount", response: "google.protobuf.Empty", service: "UserService"},
	"BlockUserMetadata":                     {action: "Block", response: "User", service: "UserService"},
	"UnblockUserMetadata":                   {action: "Unblock", response: "User", service: "UserService"},
	"ResetSecondFactorMetadata":             {action: "ResetSecondFactor", response: "User", service: "UserService"},
	"ResetAccessKeysMetadata":               {action: "ResetAccessKeys", response: "User", service: "UserService"},
	"IssueUserTokenMetadata":                {action: "Issue", response: "IssueUserTokenResponse", service: "UserTokenService"},
	"RevokeUserTokenMetadata":               {action: "Revoke", response: "RevokeUserTokenResponse", service: "UserTokenService"},
}

// A type tag identifies a wire shape, never an owner, scope or target.
// Arbitrary strings from the stored description and type URL are not labels.
func knownOperationKind(metadata, response *anypb.Any) (operationKind, bool) {
	name, ok := strings.CutPrefix(metadata.GetTypeUrl(), iamOperationTypePrefix)
	if !ok {
		return operationKind{}, false
	}
	kind, ok := operationKinds[name]
	if !ok {
		return operationKind{}, false
	}
	if response != nil {
		expected := iamOperationTypePrefix + kind.response
		if kind.response == "google.protobuf.Empty" {
			expected = "type.googleapis.com/google.protobuf.Empty"
		}
		if response.GetTypeUrl() != expected {
			return operationKind{}, false
		}
	}
	return kind, true
}

// AuthorReceipt returns only the outcome. The caller must independently
// establish authorship and scope before exposing the operation ID.
func AuthorReceipt(op *operations.Operation) *operationpb.Operation {
	return OperationToProto(authorReceipt(op))
}

func authorReceipt(op *operations.Operation) *operations.Operation {
	if op == nil {
		return nil
	}
	minimal := operations.Operation{ID: op.ID, Done: op.Done}
	if op.Done {
		if op.Error != nil {
			code := op.Error.GetCode()
			if code < int32(codes.Canceled) || code > int32(codes.Unauthenticated) {
				code = int32(codes.Unknown)
			}
			minimal.Error = &rpcstatus.Status{Code: code}
		} else {
			minimal.Response = &anypb.Any{TypeUrl: "type.googleapis.com/google.protobuf.Empty"}
		}
	}
	return &minimal
}

// HistoryOperationToProto is the common short view for object history and
// both administrative feeds. No stored payload or identity is copied.
func HistoryOperationToProto(op *operations.Operation) *operationpb.Operation {
	out := AuthorReceipt(op)
	if out == nil {
		return nil
	}
	out.CreatedAt = TimestampProto(op.CreatedAt)
	out.ModifiedAt = TimestampProto(op.ModifiedAt)
	if kind, ok := knownOperationKind(op.Metadata, op.Response); ok {
		out.Description = kind.action
	} else if op.Metadata.GetTypeUrl() == archivedInviteType &&
		(op.Response == nil || op.Response.GetTypeUrl() == iamOperationTypePrefix+"User") {
		// Historical rows keep their original wire type. The tag is only a
		// display label, and the archived payload stays in storage.
		out.Description = "Invite"
	}
	return out
}
