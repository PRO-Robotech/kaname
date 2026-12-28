// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// tx.go — opaque transaction handle for the service layer.
//
// `Tx` is an opaque transaction handle. The service layer drives its lifecycle
// (Begin via TxBeginner, Commit/Rollback here) but never inspects the concrete
// type. The concrete pgx transaction is materialized only inside repo/pg
// adapters via a type assertion (see repo/kaname/pg/service_tx.go::txAsPgx).
package service

import "github.com/PRO-Robotech/kaname/internal/transaction"

// Tx aliases the common transaction handle so that service adapters and
// operation recorders can share method signatures and the active transaction.
type Tx = transaction.Tx
