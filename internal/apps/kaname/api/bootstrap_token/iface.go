// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// iface.go — narrow port interfaces for the bootstrap-token use-case.
//
// Clean Architecture: the use-case depends on these; concrete adapters live in
// internal/repo/kaname/pg (BootstrapStore) and internal/bootstraptokenwire
// (LocalMinter, over the platform token signer), wired in cmd/kaname. No
// pgx / grpc imports here (only the domain DTOs, mirroring sa_keys).
//
// ─────────────────────────────────────────────────────────────────────────────
// ЧЕГО ЗДЕСЬ БОЛЬШЕ НЕТ — И ПОЧЕМУ ЭТО СНЯТО, А НЕ ОТСТАВЛЕНО (задача kacho#1119)
//
// Здесь стояли два порта к внешнему поставщику удостоверений: заведение его
// OAuth-клиента (`OAuthClientAdmin.CreateOAuthClient`) и обмен подписанного
// утверждения на токен (`TokenExchanger.Exchange`), плюс признак его
// недоступности. Оба сняты вместе со своим предметом: удостоверение чеканит
// НАШ подписант (`LocalMinter`), и дороги к поставщику на этом пути нет вовсе.
//
// Отставить их «на случай посадки без своей чеканки» было бы хуже, чем снять.
// Порт без вызывающего неотличим от исправного, а страж старта, требующий
// пригодного адреса и якоря для стороны, с которой процесс не разговаривает,
// отправляет оператора чинить дорогу, по которой никто не пойдёт.
//
// Техника, ради которой эти порты стоило перечитать перед снятием, — обёртывание
// причины отказа так, чтобы наружу ушёл фиксированный текст, а в журнал приехало
// то, что ответила сеть, — ПЕРЕНЕСЕНА на нашу полосу
// (`bootstraptokenwire.localMint`, проба `cause_survives_test.go`), а не
// потеряна вместе с ними.
package bootstrap_token

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// BootstrapStore commits or confirms the fixed bootstrap OAuth-client mapping
// under the provisioning lock. The verifier is derived from the configured
// bootstrap private key before entering the store.
type BootstrapStore interface {
	EnsureMapping(ctx context.Context, tx service.Tx, c domain.ServiceAccountOAuthClient) error
}
