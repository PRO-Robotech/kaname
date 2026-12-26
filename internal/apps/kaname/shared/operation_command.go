// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

// OperationCommand identifies a proposed write, never a read permission.
// It is built only at admission, from the typed command made by Kaname.
// Reconstructing it later from an old row would turn an index into proof.
type OperationCommand struct {
	Metadata string
	Object   domain.ResourceRef
	Parent   domain.ResourceRef // proposed owner, for a new object only
	Mirror   bool
}

type operationParentKey struct{}

// The admission of a new role or binding already has a validated owner.
// The public metadata for these commands does not carry its full path.
func WithOperationParent(ctx context.Context, parent domain.ResourceRef) context.Context {
	return context.WithValue(ctx, operationParentKey{}, parent)
}

func OperationRoleParent(r domain.Role) domain.ResourceRef {
	switch {
	case r.ProjectID != "" && r.AccountID == "" && r.ClusterID == "":
		return domain.ResourceRef{Type: domain.ScopeTypeProjectDotted, ID: string(r.ProjectID)}
	case r.AccountID != "" && r.ProjectID == "" && r.ClusterID == "":
		return domain.ResourceRef{Type: domain.ScopeTypeAccountDotted, ID: string(r.AccountID)}
	case string(r.ClusterID) == domain.ClusterSingletonID && r.ProjectID == "" && r.AccountID == "":
		return domain.ResourceRef{Type: domain.ScopeTypeClusterDotted, ID: string(r.ClusterID)}
	default:
		return domain.ResourceRef{}
	}
}

func OperationCommandAtAdmission(ctx context.Context, metadata *anypb.Any) (OperationCommand, bool) {
	if _, ok := knownOperationKind(metadata, nil); !ok {
		return OperationCommand{}, false
	}
	raw, err := metadata.UnmarshalNew()
	if err != nil || len(raw.ProtoReflect().GetUnknown()) > 0 {
		return OperationCommand{}, false
	}
	c := OperationCommand{Metadata: strings.TrimPrefix(metadata.TypeUrl, iamOperationTypePrefix)}
	point := func(kind, id string) (OperationCommand, bool) {
		if kind == "" || id == "" {
			return OperationCommand{}, false
		}
		c.Object = domain.ResourceRef{Type: kind, ID: id}
		return c, true
	}
	cluster := domain.ResourceRef{Type: domain.ScopeTypeClusterDotted, ID: domain.ClusterSingletonID}
	account := func(id string) domain.ResourceRef {
		return domain.ResourceRef{Type: domain.ScopeTypeAccountDotted, ID: id}
	}
	create := func(kind, id string, parent domain.ResourceRef) (OperationCommand, bool) {
		switch parent.Type {
		case domain.ScopeTypeAccountDotted, domain.ScopeTypeProjectDotted:
			if parent.ID == "" {
				return OperationCommand{}, false
			}
		case domain.ScopeTypeClusterDotted:
			if parent != cluster {
				return OperationCommand{}, false
			}
		default:
			return OperationCommand{}, false
		}
		c.Parent = parent
		return point(kind, id)
	}
	switch m := raw.(type) {
	case *iamv1.CreateAccountMetadata:
		return create("iam.account", m.AccountId, cluster)
	case *iamv1.CreateProjectMetadata:
		return create("iam.project", m.ProjectId, account(m.AccountId))
	case *iamv1.CreateGroupMetadata:
		return create("iam.group", m.GroupId, account(m.AccountId))
	case *iamv1.CreateServiceAccountMetadata:
		return create("iam.serviceAccount", m.ServiceAccountId, account(m.AccountId))
	case *iamv1.CreateRoleMetadata:
		parent, _ := ctx.Value(operationParentKey{}).(domain.ResourceRef)
		return create("iam.role", m.RoleId, parent)
	case *iamv1.CreateAccessBindingMetadata:
		parent, _ := ctx.Value(operationParentKey{}).(domain.ResourceRef)
		if (parent.Type == domain.ScopeTypeAccountDotted && parent.ID != m.AccountId) || (parent.Type != domain.ScopeTypeAccountDotted && m.AccountId != "") {
			return OperationCommand{}, false
		}
		return create("iam.accessBinding", m.AccessBindingId, parent)
	case *iamv1.UpdateAccountMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.SuspendAccountMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.ResumeAccountMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.DeleteAccountMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.CreateGrantDelegationMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.UpdateGrantDelegationMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.RevokeGrantDelegationMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.CreateIdentityProviderMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.PrepareIdentityProviderPolicyMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.RevokeIdentityProviderKeyMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.UpdateIdentityProviderConfigMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.EnableIdentityProviderMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.DisableIdentityProviderMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.RetireIdentityProviderMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.ResendInviteMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.RemoveUserFromAccountMetadata:
		return point("iam.account", m.AccountId)
	case *iamv1.CreateMembershipMetadata:
		// Invitations can reuse an existing person. Their candidate ID
		// cannot attach the operation to that person.
		return point("iam.account", m.AccountId)
	case *iamv1.UpdateProjectMetadata:
		return point("iam.project", m.ProjectId)
	case *iamv1.DeleteProjectMetadata:
		return point("iam.project", m.ProjectId)
	case *iamv1.UpdateGroupMetadata:
		return point("iam.group", m.GroupId)
	case *iamv1.DeleteGroupMetadata:
		return point("iam.group", m.GroupId)
	case *iamv1.AddGroupMemberMetadata:
		return point("iam.group", m.GroupId)
	case *iamv1.RemoveGroupMemberMetadata:
		return point("iam.group", m.GroupId)
	case *iamv1.UpdateServiceAccountMetadata:
		return point("iam.serviceAccount", m.ServiceAccountId)
	case *iamv1.DeleteServiceAccountMetadata:
		return point("iam.serviceAccount", m.ServiceAccountId)
	case *iamv1.EnableServiceAccountMetadata:
		return point("iam.serviceAccount", m.ServiceAccountId)
	case *iamv1.DisableServiceAccountMetadata:
		return point("iam.serviceAccount", m.ServiceAccountId)
	case *iamv1.IssueSAKeyMetadata:
		return point("iam.serviceAccount", m.ServiceAccountId)
	case *iamv1.RevokeSAKeyMetadata:
		return point("iam.serviceAccount", m.ServiceAccountId)
	case *iamv1.UpdateRoleMetadata:
		return point("iam.role", m.RoleId)
	case *iamv1.DeleteRoleMetadata:
		return point("iam.role", m.RoleId)
	case *iamv1.UpdateAccessBindingMetadata:
		return point("iam.accessBinding", m.AccessBindingId)
	case *iamv1.DeleteAccessBindingMetadata:
		return point("iam.accessBinding", m.AccessBindingId)
	case *iamv1.RevokeAccessBindingMetadata:
		return point("iam.accessBinding", m.AccessBindingId)
		// A person's historical home account does not delimit their identity.
	case *iamv1.UpdateUserMetadata:
		return point("iam.user", m.UserId)
	case *iamv1.DeleteUserMetadata:
		return point("iam.user", m.UserId)
	case *iamv1.BlockUserMetadata:
		return point("iam.user", m.UserId)
	case *iamv1.UnblockUserMetadata:
		return point("iam.user", m.UserId)
	case *iamv1.ResetSecondFactorMetadata:
		return point("iam.user", m.UserId)
	case *iamv1.ResetAccessKeysMetadata:
		return point("iam.user", m.UserId)
	case *iamv1.IssueUserTokenMetadata:
		return point("iam.user", m.UserId)
	case *iamv1.RevokeUserTokenMetadata:
		return point("iam.user", m.UserId)
	case *iamv1.RegisterAccessKeyMetadata:
		return point("iam.user", m.UserId)
	case *iamv1.RevokeAccessKeyMetadata:
		return point("iam.user", m.UserId)
	case *iamv1.ForceLogoutMetadata:
		return point("iam.user", m.UserId)
	case *iamv1.RevokeMetadata:
		return point("iam.user", m.UserId)
	case *iamv1.ApplyModuleMetadata, *iamv1.ApplyCatalogPublicationMetadata,
		*iamv1.CreateInteractiveClientMetadata, *iamv1.UpdateInteractiveClientMetadata, *iamv1.DeleteInteractiveClientMetadata,
		*iamv1.GrantClusterAdminMetadata, *iamv1.RevokeClusterAdminMetadata:
		return point(cluster.Type, cluster.ID)
	case *iamv1.UpdateResourceMetadataMetadata:
		c.Mirror = true
		return point(m.ResourceType, m.ResourceId)
	default:
		return OperationCommand{}, false
	}
}
