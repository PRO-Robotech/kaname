// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// HumanAdmissionParticipant — транзакции регистрации/admission и жизненного цикла личности.
// Fresh registration can use a separately attested, insert-only ceremony.
// Existing identities and invitations use GLOBAL Identity admission.
type HumanAdmissionParticipant struct {
	repo                 *Repository
	bundle               *granteffect.Bundle
	personal             *Repository
	parallelRegistration bool
	orderedRegistration  bool
}

func NewHumanAdmissionParticipant(ctx context.Context, repo *Repository, bundle *granteffect.Bundle) (*HumanAdmissionParticipant, error) {
	if repo == nil || repo.master == nil {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	if err := bundle.Validate(); err != nil {
		return nil, err
	}
	if err := repo.ValidateAuthorityRuntime(ctx); err != nil {
		return nil, err
	}
	parallelRegistration, ordered, err := validateParallelRegistrationEntry(ctx, repo.master)
	if err != nil {
		return nil, err
	}
	return &HumanAdmissionParticipant{repo: repo, bundle: bundle, parallelRegistration: parallelRegistration, orderedRegistration: ordered}, nil
}

// Настройка копии сохраняет исходное хранилище и явно помнит даже выбор nil.
func (s *RegistrationStore) WithHumanAdmissionParticipant(p *HumanAdmissionParticipant) *RegistrationStore {
	copy := *s
	copy.participantConfigured = true
	copy.participant = p
	return &copy
}

func (s *RegistrationStore) beginAdmissionSession(ctx context.Context) (*humanSessionWriter, error) {
	if s == nil || s.pool == nil {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	if s.participantConfigured {
		return s.participant.begin(ctx, s.pool)
	}
	w, err := beginHumanSessionWriter(ctx, s.pool)
	if err != nil {
		return nil, err
	}
	// Legacy admission пишет users после person/code locks. Поэтому общий
	// fence должен предшествовать им, как у Repository.Writer: иначе DELETE
	// держит compat и ждёт person, а поздний users statement guard — наоборот.
	// Только advisory drain: schema attestation и её fail-closed проверки
	// остаются на прежних местах; чистые session writers сюда не входят.
	if _, err := w.tx.Exec(ctx, "SELECT pg_advisory_xact_lock(1262569292,0)"); err != nil {
		return nil, preparedEntryFailure(err, policyRollback(ctx, w.tx))
	}
	return w, nil
}

// Параметры церемонии названы явно: координатор передаёт RC и начинает
// authority entry до person/row/advisory locks. Никакого повторного pool slot.
func (p *HumanAdmissionParticipant) beginCeremonyTx(ctx context.Context, options pgx.TxOptions) (pgx.Tx, error) {
	if options != ceremonyWriterTx() {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	return p.repo.master.BeginTx(ctx, ceremonyWriterTx())
}

func (p *HumanAdmissionParticipant) begin(ctx context.Context, pool *pgxpool.Pool) (*humanSessionWriter, error) {
	if p == nil || p.repo == nil || p.repo.master == nil || p.repo.master != pool {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	if err := p.bundle.Validate(); err != nil {
		return nil, err
	}
	if candidate, ok := kaname.RegistrationCandidateFromContext(ctx); ok && p.parallelRegistration {
		tx, err := p.beginParallelRegistration(ctx, candidate)
		if err != nil {
			return nil, err
		}
		if tx != nil {
			w := &humanSessionWriter{tx: tx}
			if p.personal == nil {
				w.personal = &personalBootstrapAttempt{participant: p, branch: "fresh"}
			}
			return w, nil
		}
	}
	intent := kaname.AuthorityWriteIntent{Kind: kaname.AuthorityIdentity, Bundle: p.bundle, Plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}}
	w, err := p.repo.coordinatedAuthorityWriterWithBegin(ctx, intent, "participant", p.beginCeremonyTx)
	if err != nil {
		return nil, err
	}
	// Одна аттестованная TX передаётся session/mirror/owner-intent/outbox.
	// Закрытое свидетельство остаётся в TX; обычный writer не получает semantic checker.
	return &humanSessionWriter{tx: w.tx}, nil
}
