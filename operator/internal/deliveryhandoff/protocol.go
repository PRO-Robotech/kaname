// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package deliveryhandoff defines the operator-to-initializer activation exchange.
package deliveryhandoff

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	PreviousProcessesAnnotation = "install.kaname.cloud/previous-processes-isolated"
)

type Handoff struct {
	InstallationGeneration     int64  `json:"installationGeneration"`
	DeploymentUID              string `json:"deploymentUID"`
	DeploymentGeneration       int64  `json:"deploymentGeneration"`
	SourceRevision             string `json:"sourceRevision"`
	SourcePods                 string `json:"sourcePods"`
	PreviousProcessesChallenge string `json:"previousProcessesChallenge,omitempty"`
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

// NewPreviousProcessesChallenge issues a fresh token for one approval and source cohort.
func (b Binding) NewPreviousProcessesChallenge(generation, database string) string {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	return b.previousProcessesChallenge(hex.EncodeToString(nonce[:]), generation, database)
}

func (b Binding) MatchesPreviousProcessesChallenge(challenge, generation, database string) bool {
	const nonceLength = 32
	const digestLength = 64
	if len(challenge) != nonceLength+digestLength {
		return false
	}
	if _, err := hex.DecodeString(challenge[:nonceLength]); err != nil {
		return false
	}
	return challenge == b.previousProcessesChallenge(challenge[:nonceLength], generation, database)
}

func (b Binding) previousProcessesChallenge(nonce, generation, database string) string {
	// The output revision and challenge are added to the binding after the
	// owner has confirmed the source revision and database approval.
	b.Revision, b.PreviousProcessesChallenge = "", ""
	input, err := json.Marshal(struct {
		Binding                     Binding
		Nonce, Generation, Database string
	}{b, nonce, generation, database})
	if err != nil {
		panic(err) // These fields are all primitive values.
	}
	return nonce + fmt.Sprintf("%x", sha256.Sum256(input))
}

func (b Binding) PreviousProcessesConfirmed(challenge, annotation, generation, database string) bool {
	if b.PreviousProcessesChallenge == "" {
		return challenge == ""
	}
	return b.PreviousProcessesChallenge == challenge && annotation == challenge &&
		b.MatchesPreviousProcessesChallenge(challenge, generation, database)
}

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
