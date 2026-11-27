// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/corelib/migratorcli/cobraargs"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"
)

func newRepairOrphanMirrorsCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "repair-orphan-mirrors",
		Short: "Восстановить родителей зеркала из сохранённых цепей от имени владельца БД",
		Args:  cobraargs.NoExtraArguments,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dsn, err := validatedMigrationDSN(opts)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
			defer cancel()
			pool, err := pgxpool.New(ctx, dsn)
			if err != nil {
				return err
			}
			defer pool.Close()
			store, err := kanamepg.NewOrphanMirrorAdapter(pool).ForOwnerRepair(ctx)
			if err != nil {
				return err
			}
			result, err := seed.NewOrphanMirrorSweeper(store, seed.OrphanMirrorConfig{}).RunOnce(ctx)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
}
