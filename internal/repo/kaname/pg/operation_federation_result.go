// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const federationIAMTypePrefix = "type.googleapis.com/kaname.cloud.iam.v1."
const federationProviderResponseType = federationIAMTypePrefix + "IdentityProvider"

var federationOperationKinds = map[string]workloadfed.ExternalIssuerCommandKind{
	"CreateIdentityProviderMetadata":        workloadfed.CommandCreateIssuer,
	"PrepareIdentityProviderPolicyMetadata": workloadfed.CommandPreparePolicy,
	"RevokeIdentityProviderKeyMetadata":     workloadfed.CommandRevokeKey,
	"UpdateIdentityProviderConfigMetadata":  workloadfed.CommandUpdateConfig,
	"EnableIdentityProviderMetadata":        workloadfed.CommandEnableIssuer,
	"DisableIdentityProviderMetadata":       workloadfed.CommandDisableIssuer,
	"RetireIdentityProviderMetadata":        workloadfed.CommandRetireIssuer,
}

type federationOutcome struct {
	kind        workloadfed.ExternalIssuerCommandKind
	accountView bool
	provider    *iamv1.IdentityProvider
	change      *iamv1.ExternalIssuerChangeResult
}

// Decode only the committed outcome fields. The live public Get supplies
// configuration and the caller's current binding visibility.
func readFederationOutcome(accountID string, metadata, result *anypb.Any) (federationOutcome, bool) {
	name, isIAM := strings.CutPrefix(metadata.GetTypeUrl(), federationIAMTypePrefix)
	if !isIAM {
		return federationOutcome{}, false
	}
	if result.GetTypeUrl() == federationProviderResponseType {
		kind := federationOperationKinds[name]
		raw, err := metadata.UnmarshalNew()
		admission, ok := raw.(interface {
			GetAccountId() string
			GetProviderId() string
			GetPurpose() iamv1.IdentityProvider_Purpose
		})
		var resultPB iamv1.IdentityProvider
		if kind == "" || err != nil || !ok || result.UnmarshalTo(&resultPB) != nil ||
			admission.GetAccountId() != accountID || resultPB.GetAccountId() != accountID ||
			(resultPB.GetPurpose() != iamv1.IdentityProvider_WORKLOAD && resultPB.GetPurpose() != iamv1.IdentityProvider_HUMAN_LOGIN) ||
			admission.GetPurpose() != resultPB.GetPurpose() ||
			(admission.GetProviderId() != resultPB.GetId() && (kind != workloadfed.CommandCreateIssuer || admission.GetProviderId() != "")) {
			return federationOutcome{}, true
		}
		provider := &iamv1.IdentityProvider{
			Id: resultPB.GetId(), AccountId: accountID, Purpose: resultPB.GetPurpose(), State: resultPB.GetState(),
			Etag: resultPB.GetEtag(), ObjectRevision: resultPB.GetObjectRevision(),
			ConfigRevision: resultPB.GetConfigRevision(), TrustEpoch: resultPB.GetTrustEpoch(),
		}
		change := &iamv1.ExternalIssuerChangeResult{
			ProviderId: provider.GetId(), State: provider.GetState().String(), Etag: provider.GetEtag(),
			ObjectRevision: provider.GetObjectRevision(), AssertionAudience: resultPB.GetWorkload().GetAssertionAudience(),
		}
		if policies := resultPB.GetWorkload().GetPolicies(); len(policies) == 1 {
			change.PolicyVersion, change.PolicyDigest = policies[0].GetVersion(), policies[0].GetDigest()
		}
		return federationOutcome{kind: kind, provider: provider, change: change}, true
	}
	var resultPB iamv1.Account
	if name != "UpdateAccountMetadata" || result.UnmarshalTo(&resultPB) != nil || resultPB.GetExternalIssuerChangeResult() == nil {
		return federationOutcome{}, false
	}
	var admission iamv1.UpdateAccountMetadata
	state, knownState := iamv1.IdentityProvider_State_value[resultPB.GetExternalIssuerChangeResult().GetState()]
	if metadata.UnmarshalTo(&admission) != nil || admission.GetAccountId() != accountID || resultPB.GetId() != accountID || !knownState {
		return federationOutcome{}, true
	}
	change := resultPB.GetExternalIssuerChangeResult()
	change.ProtoReflect().SetUnknown(nil)
	return federationOutcome{accountView: true, change: change, provider: &iamv1.IdentityProvider{
		Id: change.GetProviderId(), AccountId: accountID, Purpose: iamv1.IdentityProvider_WORKLOAD,
		State: iamv1.IdentityProvider_State(state), Etag: change.GetEtag(), ObjectRevision: change.GetObjectRevision(),
	}}, true
}

func (r *operationOwnerReads) federationResult(ctx context.Context, args pgx.NamedArgs, accountID string, metadata, result *anypb.Any, receipt *operations.Operation) (*operations.Operation, bool) {
	outcome, handled := readFederationOutcome(accountID, metadata, result)
	if !handled {
		return receipt, false
	}
	provider := outcome.provider
	if provider.GetId() == "" || provider.GetObjectRevision() < 1 || provider.GetEtag() == "" || provider.GetState() == iamv1.IdentityProvider_STATE_UNSPECIFIED {
		return receipt, true
	}
	view := shared.FederationOperationView{Account: outcome.accountView}
	if requested, ok := shared.FederationMutationView(ctx); ok {
		view = requested
	}
	live, err := r.readFederation(context.WithValue(ctx, operationPrimaryRead{}, true), accountID, provider.GetId(), view.Account)
	if err != nil || live == nil {
		return receipt, true
	}
	// Repeat the trusted admission and session predicates after both live reads.
	const confirm = `SELECT coalesce((SELECT i.command_kind FROM kaname.external_issuer_command_idempotency i
 WHERE i.operation_id=o.id AND i.account_id=a.account_id AND i.actor_user_id=a.principal_id),'')` + readOperationResultSQL
	var commandKind string
	if err := r.pool.QueryRow(ctx, confirm, args).Scan(&commandKind); err != nil {
		return receipt, true
	}
	if outcome.kind == "" {
		outcome.kind = workloadfed.ExternalIssuerCommandKind(commandKind)
	}
	projected, projectedMetadata := outcome.project(live, view)
	if projected == nil || projectedMetadata == nil {
		return receipt, true
	}
	data, err := anypb.New(projected)
	if err != nil {
		return receipt, true
	}
	meta, err := anypb.New(projectedMetadata)
	if err != nil {
		return receipt, true
	}
	return &operations.Operation{ID: receipt.ID, Done: true, Metadata: meta, Response: data}, true
}

func (o federationOutcome) project(live proto.Message, view shared.FederationOperationView) (proto.Message, proto.Message) {
	provider, change := o.provider, o.change
	if view.Account {
		account, ok := live.(*iamv1.Account)
		items := account.GetExternalIssuers().GetItems()
		if !ok || account.GetId() != provider.GetAccountId() || provider.GetPurpose() != iamv1.IdentityProvider_WORKLOAD || len(items) != 1 ||
			items[0].GetId() != provider.GetId() || items[0].GetAccountId() != provider.GetAccountId() ||
			items[0].GetAssertionAudience() != change.GetAssertionAudience() || items[0].GetObjectRevision() < provider.GetObjectRevision() {
			return nil, nil
		}
		out := proto.CloneOf(account)
		out.ExternalIssuerChangeResult = proto.CloneOf(change)
		if o.kind == workloadfed.CommandRevokeKey && change.GetRevokedKeyId() == "" {
			// A cross-surface mutation already proved the exact command digest.
			out.ExternalIssuerChangeResult.RevokedKeyId = view.KeyID
		}
		if items[0].GetEtag() != provider.GetEtag() {
			out.ExternalIssuers = nil
		}
		return out, &iamv1.UpdateAccountMetadata{AccountId: provider.GetAccountId()}
	}
	current, ok := live.(*iamv1.IdentityProvider)
	if !ok || current.GetId() != provider.GetId() || current.GetAccountId() != provider.GetAccountId() ||
		current.GetPurpose() != provider.GetPurpose() || current.GetObjectRevision() < provider.GetObjectRevision() ||
		current.GetWorkload().GetAssertionAudience() != change.GetAssertionAudience() {
		return nil, nil
	}
	meta := shared.IdentityProviderOperationMetadata(o.kind, provider.GetAccountId(), provider.GetId(), provider.GetPurpose())
	if current.GetEtag() == provider.GetEtag() && current.GetState() == provider.GetState() {
		return current, meta
	}
	// Preserve the original outcome on later revisions. Current visibility can
	// change independently of the already committed command.
	if provider.GetPurpose() == iamv1.IdentityProvider_WORKLOAD {
		workload := &iamv1.WorkloadIdentityProviderView{
			AssertionAudience: change.GetAssertionAudience(), ActiveBindingsCount: current.GetWorkload().GetActiveBindingsCount(),
		}
		if change.GetPolicyVersion() > 0 {
			workload.Policies = []*iamv1.WorkloadIdentityProviderPolicy{{Version: change.GetPolicyVersion(), Digest: change.GetPolicyDigest()}}
		}
		provider.Config = &iamv1.IdentityProvider_Workload{Workload: workload}
	}
	return provider, meta
}
