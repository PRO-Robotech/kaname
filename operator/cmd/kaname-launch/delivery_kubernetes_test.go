// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/operator/internal/deliveryhandoff"
)

type deliveryTestTransport func(*http.Request) (*http.Response, error)

func (f deliveryTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDeliveryKubernetesRechecksDecidedHandoff(t *testing.T) {
	for _, tc := range []struct {
		name          string
		change        string
		want, wantErr bool
	}{
		{name: "fresh activation", want: true},
		{name: "different installation", change: "installation UID"},
		{name: "installation generation changed", change: "installation generation"},
		{name: "restart after request", change: "restart"},
		{name: "deployment deleted", change: "deployment absent"},
		{name: "replacement deployment after examination", change: "deployment UID"},
		{name: "deployment generation changed after examination", change: "deployment generation"},
		{name: "deployment owner changed after examination", change: "deployment owner"},
		{name: "deployment is terminating", change: "deployment terminating"},
		{name: "previous ReplicaSet changed after examination", change: "ReplicaSet"},
		{name: "source Pod changed after examination", change: "source"},
		{name: "initializing Pod deleted after examination", change: "initializer"},
		{name: "operator rejected the new request", change: "denied"},
		{name: "stale decision from an earlier request", change: "old decision", wantErr: true},
		{name: "API forbids verification", change: "Kubernetes API", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := deliveryhandoff.Binding{
				Handoff: deliveryhandoff.Handoff{
					InstallationGeneration: 4, DeploymentGeneration: 7, DeploymentUID: "deployment",
					SourceRevision: "source", SourcePods: "observed sources",
				},
				Namespace: "kaname", Installation: "account", InstallationUID: "installation",
				BaseRevision: "base", RestartHash: deliveryhandoff.RestartHash("before"), Revision: "approved",
			}
			approval := deliveryApproval{generation: testDeliveryGeneration, database: strings.Repeat("2", 64)}
			request := deliveryhandoff.Request{
				Nonce: strings.Repeat("a", 32), PodName: "initializer", PodUID: "initializer-uid", Revision: binding.Revision,
			}
			decision := deliveryhandoff.Decision{
				Request: request,
				Pods: []deliveryhandoff.ObjectVersion{
					{Name: "source", UID: "source-uid", ResourceVersion: "10"},
					{Name: request.PodName, UID: request.PodUID, ResourceVersion: "11"},
				},
				ReplicaSets: []deliveryhandoff.ObjectVersion{{Name: "owned", UID: "set", ResourceVersion: "12"}},
			}
			challenged := false
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer test-token" {
					t.Error("request did not carry the initializer token")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				switch r.URL.Path {
				case "/apis/install.kaname.cloud/v1alpha1/namespaces/kaname/kanameinstallations/account":
					if tc.change == "Kubernetes API" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					installation := deliveryInstallation{Metadata: deliveryObject{
						Name: binding.Installation, UID: binding.InstallationUID, Generation: binding.InstallationGeneration,
					}}
					installation.Spec.RestartToken = "before"
					switch tc.change {
					case "installation UID":
						installation.Metadata.UID = "other"
					case "installation generation":
						installation.Metadata.Generation++
					case "restart":
						if challenged {
							installation.Spec.RestartToken = "after"
						}
					}
					installation.Status.DeliveryBaseRevision = binding.BaseRevision
					installation.Status.DeliveryDatabase, installation.Status.DeliveryGeneration = approval.database, approval.generation
					installation.Status.DeliveryHandoff = &binding.Handoff
					if challenged {
						published := decision
						switch tc.change {
						case "denied":
							published.Pods, published.ReplicaSets = nil, nil
						case "old decision":
							published.Nonce = strings.Repeat("b", 32)
						}
						installation.Status.DeliveryActivation = &published
					}
					_ = json.NewEncoder(w).Encode(installation)
				case "/apis/apps/v1/namespaces/kaname/deployments/account-api":
					if tc.change == "deployment absent" {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					deployment := deliveryObject{
						Name: binding.DeploymentName(), UID: binding.DeploymentUID, Generation: binding.DeploymentGeneration + 1,
						OwnerReferences: []deliveryOwner{{APIVersion: "install.kaname.cloud/v1alpha1", Kind: "KanameInstallation",
							Name: binding.Installation, UID: binding.InstallationUID, Controller: true}},
					}
					if challenged {
						switch tc.change {
						case "deployment UID":
							deployment.UID = "replaced"
						case "deployment generation":
							deployment.Generation++
						case "deployment owner":
							deployment.OwnerReferences[0].UID = "other-owner"
						case "deployment terminating":
							now := time.Now()
							deployment.DeletionTimestamp = &now
						}
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"metadata": deployment, "spec": map[string]any{
							"template": map[string]any{"metadata": deliveryObject{Annotations: map[string]string{deliveryRevisionAnnotation: binding.Revision}}},
						},
					})
				case "/api/v1/namespaces/kaname/configmaps/account-delivery-activation":
					var data struct{ Data map[string]string }
					if r.Method != http.MethodPatch || json.NewDecoder(r.Body).Decode(&data) != nil {
						t.Error("invalid activation challenge request")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					var received deliveryhandoff.Request
					if err := json.Unmarshal([]byte(data.Data[deliveryhandoff.RequestKey]), &received); err != nil || received != request {
						t.Errorf("invalid activation challenge %+v (%v)", received, err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					challenged = true
				case "/apis/apps/v1/namespaces/kaname/replicasets/owned":
					version := decision.ReplicaSets[0]
					if tc.change == "ReplicaSet" {
						version.ResourceVersion += "1"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"metadata": version})
				case "/api/v1/namespaces/kaname/pods/source":
					version := decision.Pods[0]
					if tc.change == "source" {
						version.UID = "replaced"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"metadata": version})
				case "/api/v1/namespaces/kaname/pods/initializer":
					if tc.change == "initializer" {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"metadata": decision.Pods[1]})
				default:
					t.Errorf("unexpected Kubernetes API path %q", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			})
			client := &http.Client{Transport: deliveryTestTransport(func(r *http.Request) (*http.Response, error) {
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				return w.Result(), nil
			})}
			api := deliveryKubernetes{client: client, host: "https://kubernetes", token: func() (string, error) { return "test-token", nil }}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			got, err := api.verify(ctx, binding, approval, request)
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("activation=%v error=%v, want activation=%v error present=%v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
