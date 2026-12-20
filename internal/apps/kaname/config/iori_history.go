// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"path/filepath"
)

type IORIHistoryConfig struct {
	InstallationID string `mapstructure:"installation-id"`
	Origin         string `mapstructure:"origin"`
	SigningKeyFile string `mapstructure:"signing-key-file"`
	CAFile         string `mapstructure:"ca-file"`
	CertFile       string `mapstructure:"cert-file"`
	KeyFile        string `mapstructure:"key-file"`
}

func (c IORIHistoryConfig) Configured() bool { return c != (IORIHistoryConfig{}) }

func (c IORIHistoryConfig) Validate() error {
	if !c.Configured() {
		return nil
	}
	if c.InstallationID == "" || c.Origin == "" {
		return errors.New("authn.iori-history requires an installation ID and HTTPS origin")
	}
	for _, path := range []string{c.SigningKeyFile, c.CAFile, c.CertFile, c.KeyFile} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
			return errors.New("authn.iori-history requires absolute signing-key, CA, certificate and private-key files")
		}
	}
	return nil
}
