// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package deliveryhandoff defines the operator-to-initializer activation exchange.
package deliveryhandoff

import (
	"crypto/sha256"
	"fmt"
)

const (
	BindingEnv = "KANAME_DELIVERY_BINDING"
	PodNameEnv = "KANAME_DELIVERY_POD_NAME"
	PodUIDEnv  = "KANAME_DELIVERY_POD_UID"
	APIMount   = "/run/kaname/delivery-api"
	TokenFile  = "token"
	CAFile     = "ca.crt"
	RequestKey = "request"
)

type Handoff struct {
	InstallationGeneration int64  `json:"installationGeneration"`
	DeploymentUID          string `json:"deploymentUID"`
	DeploymentGeneration   int64  `json:"deploymentGeneration"`
	SourceRevision         string `json:"sourceRevision"`
	SourcePods             string `json:"sourcePods"`
}

type Binding struct {
	Handoff
	Namespace       string `json:"namespace"`
	Installation    string `json:"installation"`
	InstallationUID string `json:"installationUID"`
	RestartHash     string `json:"restartHash"`
	BaseRevision    string `json:"baseRevision"`
	Revision        string `json:"revision"`
}

func (b Binding) DeploymentName() string { return b.Installation + "-api" }
func (b Binding) RequestName() string    { return b.Installation + "-delivery-activation" }

func RestartHash(token string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(token))) }

type Request struct {
	Nonce    string `json:"nonce"`
	PodName  string `json:"podName"`
	PodUID   string `json:"podUID"`
	Revision string `json:"revision"`
}

type ObjectVersion struct {
	Name            string `json:"name"`
	UID             string `json:"uid"`
	ResourceVersion string `json:"resourceVersion"`
}

type Decision struct {
	Request
	Pods        []ObjectVersion `json:"pods,omitempty"`
	ReplicaSets []ObjectVersion `json:"replicaSets,omitempty"`
}

func (d Decision) Approved() bool { return len(d.Pods) > 0 && len(d.ReplicaSets) > 0 }
