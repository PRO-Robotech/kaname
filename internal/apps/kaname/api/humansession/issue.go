// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package humansession

// issue.go — ОПЕРАЦИЯ ВЫДАЧИ сессии (Р1, Р5, Д10): зовётся ИЗНУТРИ транзакции
// выдающего глагола — входом здесь, регистрацией (Ф4) и восстановлением (Ф5) —
// а не отдельным вызовом по сети: иначе отказ записи строки сессии не откатывал
// бы глагол целиком (Ф4-04).
//
// Момент и уровень назначает ЭТА операция (F4d-21): вызывающий приносит
// множество предъявленного, всё остальное — здесь.

import (
	"context"
	"fmt"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
)

// sessionIDPrefix — приставка идентификатора записи в дефисном каноне. Запись
// адресуется своим `id` ровно одним внешним путём — её владельцем на полосе
// формы (перечень своих сессий и выход из выбранной, kaname#634, Р4, Р5), и
// поэтому приставка входит в каталог приставок фундамента тем же классом, что
// `ak` и `tfm` (приёмка §0.2, DoD п.7): в фундаменте это
// `ids.PrefixHumanSessionHyphen` (corelib v1.12.0, corelib#101). В службе
// объявление одно, в домене; что выданный идентификатор принимает валидатор
// фундамента на выпуске пина, держит TestSessionIDPrefixIsInTheFoundationCanon.
const sessionIDPrefix = domain.HumanSessionIDPrefix

// Событие аудита выдачи сессии (Р14). Регистрация и восстановление своего
// события входа не дублируют — их различают их события (Ф3-47).
const AuditSessionIssued = "iam.session.issued"

// IssueInput — что приносит выдающий глагол.
type IssueInput struct {
	// OperationAccountID is a server-selected restriction on a new login.
	// Ordinary person-wide logins explicitly receive a global scope.
	OperationAccountID domain.AccountID
	User               domain.User
	// Presented — множество предъявленного (Ф11 Р2); уровень выводится
	// правилом, а не приносится.
	Presented []assurance.Presentation
	// At — момент аутентификации (часы полосы, форма Ф-д).
	At time.Time
	// TTL — срок с момента выдачи (настройка, Р3).
	TTL time.Duration
	// EmitAudit — писать ли событие выдачи здесь; выдающий глагол, у которого
	// своё событие (регистрация, восстановление), выключает.
	EmitAudit bool
	// AccessKeyID — ключ, утверждением которого выдана сессия (Ф13 Р10);
	// пусто — выдача не ключом. Поле идёт ТОЛЬКО в событие выдачи: состав
	// ЗАПИСИ сессии им не расширяется (Ф13 §7 инв. 11) — ключ есть факт о
	// том, ЧЕМ вошли, а не свойство сессии, и читателя в записи у него нет.
	AccessKeyID domain.AccessKeyID
	// Client — описание клиента, каким его назвал выдающий запрос (kaname#634,
	// Р3), уже приведённое типом домена. Отсутствие — нулевое значение. Пишется
	// ТОЛЬКО здесь, в запись; в событие выдачи не идёт.
	Client domain.ClientDescription
}

// SessionMaterial — случайный материал одной операции, сохраняемый между попытками.
// Поля закрыты: вызывающий не может подменить идентификатор или носитель.
type SessionMaterial struct {
	id     domain.HumanSessionID
	bearer domain.SessionBearer
}

// IssueSession — запись, память первой аутентификации и (если просили)
// событие — ОДНОЙ транзакцией writer'а вызывающего. Возвращает записанную
// сессию и свежий носитель.
func IssueSession(ctx context.Context, w Writer, in IssueInput) (domain.HumanSession, domain.SessionBearer, error) {
	var material SessionMaterial
	return IssueSessionPrepared(ctx, w, in, &material)
}

// IssueSessionPrepared повторно записывает тот же материал после отката попытки.
func IssueSessionPrepared(ctx context.Context, w Writer, in IssueInput, material *SessionMaterial) (domain.HumanSession, domain.SessionBearer, error) {
	if in.User.ID == "" {
		return domain.HumanSession{}, domain.SessionBearer{}, fmt.Errorf("issue session: user required")
	}
	if in.TTL <= 0 {
		return domain.HumanSession{}, domain.SessionBearer{}, fmt.Errorf("issue session: ttl must be positive")
	}
	if in.At.IsZero() {
		return domain.HumanSession{}, domain.SessionBearer{}, fmt.Errorf("issue session: moment required")
	}
	level, ok := assurance.LevelOf(in.Presented)
	if !ok {
		return domain.HumanSession{}, domain.SessionBearer{}, fmt.Errorf("issue session: presented methods yield no assurance level")
	}
	methods := make([]string, 0, len(in.Presented))
	for _, p := range in.Presented {
		methods = append(methods, p.Method().String())
	}
	if material == nil {
		return domain.HumanSession{}, domain.SessionBearer{}, fmt.Errorf("issue session: material required")
	}
	if material.id == "" {
		bearer, err := domain.NewSessionBearer()
		if err != nil {
			return domain.HumanSession{}, domain.SessionBearer{}, err
		}
		material.bearer = bearer
		material.id = domain.HumanSessionID(ids.NewHyphenID(sessionIDPrefix))
	}
	bearer := material.bearer
	at := in.At.UTC()
	s := domain.HumanSession{
		OperationScope:   domain.OperationScope{Global: in.OperationAccountID == "", AccountID: in.OperationAccountID},
		ID:               material.id,
		UserID:           in.User.ID,
		AuthenticatedAt:  at,
		LastPresentedAt:  at,
		ExpiresAt:        at.Add(in.TTL),
		AssuranceLevel:   level.String(),
		PresentedMethods: methods,
		Client:           in.Client,
	}
	if err := w.InsertSession(ctx, s, bearer.Digest()); err != nil {
		return domain.HumanSession{}, domain.SessionBearer{}, err
	}
	if err := w.RememberFirstAuthentication(ctx, in.User.ID, at); err != nil {
		return domain.HumanSession{}, domain.SessionBearer{}, err
	}
	if in.EmitAudit {
		// Без адреса и без имени (гейт `audit_payload_pii`): субъект назван
		// неизменяемым идентификатором, сессия — своим, ключ — адресом `ak-…`
		// (Ф7 Р10); идентификатор удостоверения в событие не выходит.
		payload := map[string]any{
			"user_id":    string(in.User.ID),
			"session_id": string(s.ID),
			"methods":    methods,
		}
		if in.AccessKeyID != "" {
			payload["access_key_id"] = string(in.AccessKeyID)
		}
		if err := w.EmitAudit(ctx, outboxtypes.AuditEvent{
			EventType:       AuditSessionIssued,
			TenantAccountID: string(in.User.AccountID),
			Payload:         payload,
		}); err != nil {
			return domain.HumanSession{}, domain.SessionBearer{}, err
		}
	}
	return s, bearer, nil
}
