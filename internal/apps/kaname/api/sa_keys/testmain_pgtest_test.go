// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package sa_keys

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/testsupport/iamtemplate"
)

// TestMain hands this package ONE Postgres instead of one per test.
//
// The container belongs to the test BINARY, and each package is its own binary,
// so this wiring is repeated per package. Each test still gets its own database,
// cloned from a template migrated once — see pkg/pgtest for why a clone is
// the same isolation a separate container gave.
//
// Nothing starts here: the container boots on the first NewDB, so a run where
// every test skips pays nothing.
func TestMain(m *testing.M) {
	os.Exit(pgtest.Run(m, pgtest.Config{
		// Приведение схемы — ОДИН раз на пакет, у выдающего базу.
		// Прежде его приписывал каждый вызывающий своей копией; забывший
		// получал `relation … does not exist` — отказ, читающийся как дефект
		// продукта. Довод целиком — `pkg/pgtest` §searchpath.
		SearchPath: "kaname,public",
		Name:       "iam",
		Migrate:    migrateSAKeyTemplate,
	}))
}

// Template setup closes its clients before returning. PostgreSQL may still have the
// backend registered, which makes the first CREATE DATABASE ... TEMPLATE
// fail with 55006. Wait once per package, without retrying any audit test.
func migrateSAKeyTemplate(ctx context.Context, dsn string) error {
	if err := iamtemplate.Migrate(ctx, dsn); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return waitSAKeyTemplateIdle(ctx, dsn)
}

func waitSAKeyTemplateIdle(ctx context.Context, dsn string) error {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return fmt.Errorf("parse test template connection: %w", err)
	}
	template := cfg.Database
	cfg.Database = "postgres"
	admin, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("connect to test maintenance database: %w", err)
	}
	defer admin.Close(context.Background())

	for {
		var busy bool
		if err := admin.QueryRow(ctx,
			"SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = $1)", template,
		).Scan(&busy); err != nil {
			return fmt.Errorf("check template sessions: %w", err)
		}
		if !busy {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("test template is still in use: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}
