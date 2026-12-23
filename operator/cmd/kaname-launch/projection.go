// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const authnProjectionTimeout = 3 * time.Minute

var authnKeyrings = [...]struct{ file, env string }{
	{"jwks-keyring", "KANAME_JWKS_ENC_KEY"},
	{"second-factor-keyring", "KANAME_SECOND_FACTOR_ENC_KEY"},
}

func waitForAuthnReady(ctx context.Context, file string) error {
	return waitForProjection(ctx, "generated authentication readiness marker "+file+" to contain true", func() (bool, error) {
		data, err := os.ReadFile(file)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return string(data) == "true", err
	})
}

func waitForAuthnKeyrings(ctx context.Context, directory string) error {
	return waitForProjection(ctx, "both generated authentication keyring files in "+directory, func() (bool, error) {
		for _, keyring := range authnKeyrings {
			if _, err := os.Stat(filepath.Join(directory, keyring.file)); err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return false, nil
				}
				return false, err
			}
		}
		return true, nil
	})
}

func waitForProjection(ctx context.Context, description string, ready func() (bool, error)) error {
	ctx, cancel := context.WithTimeout(ctx, authnProjectionTimeout)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for ctx.Err() == nil {
		present, err := ready()
		if err != nil {
			return fmt.Errorf("waiting for %s: %w", description, err)
		}
		if present {
			return nil
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return fmt.Errorf("waiting for %s: %w", description, ctx.Err())
}
