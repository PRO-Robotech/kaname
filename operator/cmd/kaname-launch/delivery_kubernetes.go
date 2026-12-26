// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/operator/internal/deliveryhandoff"
)

const deliveryRevisionAnnotation = "install.kaname.cloud/revision"

type deliveryKubernetes struct {
	client *http.Client
	host   string
	token  func() (string, error)
}

type deliveryOwner struct {
	APIVersion string
	Kind       string
	Name       string
	UID        string
	Controller bool
}

type deliveryObject struct {
	Name              string
	UID               string
	ResourceVersion   string
	Generation        int64
	DeletionTimestamp *time.Time
	Annotations       map[string]string
	OwnerReferences   []deliveryOwner
}

type deliveryInstallation struct {
	Metadata deliveryObject
	Spec     struct {
		RestartToken string
	}
	Status struct {
		DeliveryGeneration         string
		DeliveryDatabase           string
		DeliveryBaseRevision       string
		DeliveryHandoff            *deliveryhandoff.Handoff
		DeliveryActivation         *deliveryhandoff.Decision
		PreviousProcessesChallenge string
	}
}

func openDeliveryKubernetes() (deliveryKubernetes, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return deliveryKubernetes{}, errors.New("the Kubernetes API address is unavailable")
	}
	pem, err := os.ReadFile(filepath.Join(deliveryhandoff.APIMount, deliveryhandoff.CAFile))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return deliveryKubernetes{}, errors.New("the Kubernetes API trust bundle is unavailable")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	return deliveryKubernetes{
		host: "https://" + net.JoinHostPort(host, port),
		client: &http.Client{Transport: transport, Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }},
		token: func() (string, error) {
			token, err := os.ReadFile(filepath.Join(deliveryhandoff.APIMount, deliveryhandoff.TokenFile))
			if err != nil || len(token) == 0 {
				return "", errors.New("the delivery initializer Kubernetes token is unavailable")
			}
			return strings.TrimSpace(string(token)), nil
		},
	}, nil
}

func (k deliveryKubernetes) request(ctx context.Context, method, path string, body []byte, target any) (bool, error) {
	token, err := k.token()
	if err != nil {
		return false, err
	}
	request, err := http.NewRequestWithContext(ctx, method, k.host+path, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		request.Header.Set("Content-Type", "application/merge-patch+json")
	}
	response, err := k.client.Do(request)
	if err != nil {
		return false, fmt.Errorf("delivery activation cannot contact the Kubernetes API: %w", err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusNotFound:
		return false, nil
	case http.StatusOK:
		if target != nil {
			if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(target); err != nil {
				return false, fmt.Errorf("invalid Kubernetes response for delivery activation: %w", err)
			}
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4<<20))
		}
		return true, nil
	default:
		return false, fmt.Errorf("the Kubernetes API rejected delivery activation verification (HTTP %d)", response.StatusCode)
	}
}

func namespacedDeliveryObject(path, namespace, resource, name string) string {
	return path + "/namespaces/" + url.PathEscape(namespace) + "/" + resource + "/" + url.PathEscape(name)
}

func (k deliveryKubernetes) installation(ctx context.Context, b deliveryhandoff.Binding, a deliveryApproval) (deliveryInstallation, bool, error) {
	var installation deliveryInstallation
	path := namespacedDeliveryObject("/apis/install.kaname.cloud/v1alpha1", b.Namespace, "kanameinstallations", b.Installation)
	found, err := k.request(ctx, http.MethodGet, path, nil, &installation)
	m, status := installation.Metadata, installation.Status
	current := found && m.Name == b.Installation && m.UID == b.InstallationUID && m.DeletionTimestamp == nil &&
		m.Generation == b.InstallationGeneration && deliveryhandoff.RestartHash(installation.Spec.RestartToken) == b.RestartHash &&
		status.DeliveryHandoff != nil && *status.DeliveryHandoff == b.Handoff && status.DeliveryBaseRevision == b.BaseRevision &&
		status.DeliveryGeneration == a.generation && status.DeliveryDatabase == a.database &&
		b.PreviousProcessesConfirmed(status.PreviousProcessesChallenge,
			m.Annotations[deliveryhandoff.PreviousProcessesAnnotation], a.generation, a.database)
	return installation, current, err
}

func (k deliveryKubernetes) deployment(ctx context.Context, b deliveryhandoff.Binding) (bool, error) {
	var deployment struct {
		Metadata deliveryObject
		Spec     struct {
			Template struct{ Metadata deliveryObject }
		}
	}
	path := namespacedDeliveryObject("/apis/apps/v1", b.Namespace, "deployments", b.DeploymentName())
	found, err := k.request(ctx, http.MethodGet, path, nil, &deployment)
	m := deployment.Metadata
	owned := slices.ContainsFunc(m.OwnerReferences, func(owner deliveryOwner) bool {
		return owner.Controller && owner.Name == b.Installation && owner.UID == b.InstallationUID &&
			owner.APIVersion == "install.kaname.cloud/v1alpha1" && owner.Kind == "KanameInstallation"
	})
	return found && owned && m.Name == b.DeploymentName() && m.UID == b.DeploymentUID && m.DeletionTimestamp == nil &&
		m.Generation == b.DeploymentGeneration+1 && deployment.Spec.Template.Metadata.Annotations[deliveryRevisionAnnotation] == b.Revision, err
}

func (k deliveryKubernetes) unchanged(ctx context.Context, path string, observed deliveryhandoff.ObjectVersion) (bool, error) {
	var object struct{ Metadata deliveryObject }
	found, err := k.request(ctx, http.MethodGet, path, nil, &object)
	m := object.Metadata
	return found && m.Name == observed.Name && m.UID == observed.UID && m.DeletionTimestamp == nil &&
		m.ResourceVersion == observed.ResourceVersion, err
}

func (k deliveryKubernetes) verify(ctx context.Context, b deliveryhandoff.Binding, a deliveryApproval, request deliveryhandoff.Request) ([]string, error) {
	// The launcher knows from PostgreSQL whether this approval needs owner
	// confirmation. An earlier template cannot opt out of that requirement.
	if a.reviewPending != (b.PreviousProcessesChallenge != "") {
		return nil, nil
	}
	if _, current, err := k.installation(ctx, b, a); err != nil || !current {
		return nil, err
	}
	if current, err := k.deployment(ctx, b); err != nil || !current {
		return nil, err
	}
	challenge, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	patch, err := json.Marshal(map[string]any{"data": map[string]string{deliveryhandoff.RequestKey: string(challenge)}})
	if err != nil {
		return nil, err
	}
	path := namespacedDeliveryObject("/api/v1", b.Namespace, "configmaps", b.RequestName())
	if found, err := k.request(ctx, http.MethodPatch, path, patch, nil); err != nil || !found {
		return nil, err
	}
	decision, err := k.awaitDecision(ctx, b, a, request)
	if err != nil || decision == nil || !decision.Approved() {
		return nil, err
	}
	if !slices.ContainsFunc(decision.Pods, func(pod deliveryhandoff.ObjectVersion) bool {
		return pod.Name == request.PodName && pod.UID == request.PodUID
	}) {
		return nil, nil
	}
	for _, set := range decision.ReplicaSets {
		path := namespacedDeliveryObject("/apis/apps/v1", b.Namespace, "replicasets", set.Name)
		if ok, err := k.unchanged(ctx, path, set); err != nil || !ok {
			return nil, err
		}
	}
	for _, pod := range decision.Pods {
		path := namespacedDeliveryObject("/api/v1", b.Namespace, "pods", pod.Name)
		if ok, err := k.unchanged(ctx, path, pod); err != nil || !ok {
			return nil, err
		}
	}
	if current, err := k.deployment(ctx, b); err != nil || !current {
		return nil, err
	}
	installation, current, err := k.installation(ctx, b, a)
	if err != nil || !current || !reflect.DeepEqual(installation.Status.DeliveryActivation, decision) {
		return nil, err
	}
	approved := make([]string, len(decision.Pods))
	for index, pod := range decision.Pods {
		approved[index] = pod.UID
	}
	return approved, nil
}

func (k deliveryKubernetes) awaitDecision(ctx context.Context, b deliveryhandoff.Binding, a deliveryApproval, request deliveryhandoff.Request) (*deliveryhandoff.Decision, error) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		installation, current, err := k.installation(ctx, b, a)
		if err != nil || !current {
			return nil, err
		}
		if decision := installation.Status.DeliveryActivation; decision != nil && decision.Request == request {
			return decision, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for a current delivery activation decision: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func verifyDeliveryActivation(ctx context.Context, a deliveryApproval) ([]string, error) {
	var binding deliveryhandoff.Binding
	if err := json.Unmarshal([]byte(os.Getenv(deliveryhandoff.BindingEnv)), &binding); err != nil ||
		binding.Installation == "" || binding.Namespace == "" || binding.InstallationUID == "" || binding.Revision == "" ||
		binding.InstallationGeneration <= 0 || binding.DeploymentGeneration <= 0 || binding.DeploymentUID == "" {
		return nil, nil
	}
	request := deliveryhandoff.Request{
		PodName: os.Getenv(deliveryhandoff.PodNameEnv), PodUID: os.Getenv(deliveryhandoff.PodUIDEnv), Revision: binding.Revision,
	}
	if request.PodName == "" || request.PodUID == "" {
		return nil, nil
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	request.Nonce = fmt.Sprintf("%x", nonce)
	kubernetes, err := openDeliveryKubernetes()
	if err != nil {
		return nil, err
	}
	defer kubernetes.client.CloseIdleConnections()
	return kubernetes.verify(ctx, binding, a, request)
}
