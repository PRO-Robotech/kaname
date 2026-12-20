// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/iorihistory"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func openIORIHistoryAuthority(cfg config.IORIHistoryConfig) (kanamepg.IORIHistoryAuthority, error) {
	if !cfg.Configured() {
		return nil, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	verifyPEM, err := os.ReadFile(cfg.SigningKeyFile)
	if err != nil {
		return nil, errors.New("cannot read the Iori history signing public key")
	}
	block, rest := pem.Decode(verifyPEM)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("the Iori history signing key must be one PEM public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	signingKey, ok := key.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("the Iori history signing key must use Ed25519")
	}
	rootPEM, err := os.ReadFile(cfg.CAFile)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(rootPEM) {
		return nil, errors.New("cannot load the Iori history owner's TLS CA")
	}
	certificate, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, errors.New("cannot load the Kaname Iori history client certificate")
	}
	return iorihistory.NewClient(iorihistory.Config{
		InstallationID: cfg.InstallationID, Origin: cfg.Origin, SigningKey: signingKey, Timeout: 1500 * time.Millisecond,
		TLS: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13},
	})
}
