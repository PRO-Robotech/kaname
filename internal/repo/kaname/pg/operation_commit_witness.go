// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import "github.com/jackc/pgx/v5"

// A cancellation and a recovery can both lose their reply after COMMIT.
// These witnesses live only for the immediate confirmation read. A receipt
// from an activated physical handoff can bridge one timeline change. The
// writer includes postmaster start, so a restart cannot inherit a pending
// reply. Both versions of the operation and admission must remain intact.
type operationCommitWitness struct {
	xid, authority, tuples             string
	writer, generation, previousWriter string
}

func scanOperationCommitWitness(row pgx.Row) (operationCommitWitness, error) {
	var w operationCommitWitness
	err := row.Scan(&w.xid, &w.authority, &w.tuples, &w.writer, &w.generation, &w.previousWriter)
	return w, err
}

func (w operationCommitWitness) confirms(expected operationCommitWitness) bool {
	if expected.xid == "" || expected.writer == "" || w.writer == "" || w.xid != expected.xid ||
		w.authority != expected.authority || w.tuples != expected.tuples {
		return false
	}
	if w.writer == expected.writer {
		return true
	}
	return w.previousWriter == expected.writer && expected.generation != "" && w.generation == expected.generation
}
