// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tokenrevocation — ПРАВИЛО отзыва наших токенов, объявленное один раз.
//
// # Почему правило вынесено, а не повторено
//
// Отзыв читают ДВЕ поверхности: авторитет отзыва, отвечающий на вопрос соседа, и
// читатель предъявленного на публичном слушателе. Правило у них одно, и оно
// нетривиально: ключей отсечки несколько, отзыв субъекта и клиента действует
// ВПЕРЁД, отзыв семейства — по записи выпуска и при любой отметке выпуска, а
// токен без отметки выпуска не сопоставим ни с какой отсечкой.
//
// Вторая копия разошлась бы молча и разошлась бы там, где расхождение не видно:
// имя, заведённое в составе утверждений и забытое в одной из копий, даёт
// клиента, чей отзыв доезжает до одной поверхности и не доезжает до другой, —
// при том что обе зелены на своих пробах, потому что их фикстуры чеканят состав
// сами.
//
// # Исходов ТРИ, а не два
//
// Отозван · не отозван · СПРОСИТЬ НЕ СМОГЛИ. Третий возвращается ошибкой и
// никогда не сливается со вторым: смешать их значило бы сделать сбой хранилища
// неотличимым от отсутствия отзыва, то есть завести мягкий проход при отказе
// зависимости.
//
// # Отзыв семейства — ЧАСТЬ правила, а не второй читатель (kaname#319)
//
// Выпуск собственной церемонии принадлежит семейству, и отзыв семейства снимает
// каждый его токен. Этот вопрос задаётся ЗДЕСЬ, тем же вызовом, что отсечки по
// ключам: поверхность, спросившая правило, получила и ответ о семействе — с тем
// же окном кеша и той же политикой на неответ. Отдельное обращение за
// семейством у поверхности означало бы два читателя одного решения; порт
// чтения семейства поэтому зовёт только это правило (гейт `internal/check`
// `TestFamilyVerdictHasOneReaderAndEverySurfaceAsksTheRule`).
package tokenrevocation

import (
	"context"
	"encoding/json"
	"math"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/PRO-Robotech/kaname/internal/admission"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

// FederationChainReader проверяет актуальность полной цепочки доверия Р4
// (provider -> policy -> key [без аварийного запрета] -> binding -> credential -> SA)
// на primary PostgreSQL. Порт встроен в Reader, чтобы ни одна поверхность не
// могла проверять токены Р4 без проверки цепочки (ADR-0003, kaname#1186).
type FederationChainReader interface {
	FederationChainActive(ctx context.Context, ref workloadfed.ChainRef) (bool, error)
}

// Reader — хранилище отсечек.
//
// Отвечает «с какого момента токены субъекта недействительны». Отсутствие
// записи — законный ответ «отзыва нет», а НЕ ошибка: пустое обязано означать
// пусто.
//
// Хранилище отвечает и о СЕМЕЙСТВЕ выпуска, и о цепочке Р4: порты встроены, а
// не отдельные, чтобы поверхность не могла получить правило без ответа о
// семействе или о федеративной цепочке — непровязанный ответ был бы неотличим
// от «не отозван».
type Reader interface {
	RevokedBefore(ctx context.Context, subject string) (time.Time, bool, error)
	// Удалённая или отключённая учётка возвращает false. Ошибка чтения
	// оставляет решение неизвестным.
	ServiceAccountEnabled(ctx context.Context, id string) (bool, error)
	FamilyReader
	// PersonMarks — второй вопрос правила (kaname#456, Р5а): токен, чей
	// субъект — человек с неподтверждённым адресом, недействителен. Вопрос
	// задаётся тому же предикату допуска, что у двери решения (`admission`);
	// своего чтения отметки у правила нет, и копии в поверхности нет.
	admission.Marks
	// FederationChainReader — проверка активной цепочки Р4 (ADR-0003).
	FederationChainReader
}

// FamilyReader — хранилище принадлежности выпуска семейству.
//
// Отвечает «отозвано ли семейство, которому принадлежит выпуск с этим
// идентификатором». Отозвано — и когда семейство отозвано, и когда его строки
// больше нет: снятое семейство живых выпусков не оставляет. Выпуск, семейству
// не принадлежащий, — законный ответ «нет», а не ошибка.
type FamilyReader interface {
	FamilyRevoked(ctx context.Context, jti string) (bool, error)
}

// FamilyRevoked — половина правила о семействе: отозвано ли семейство выпуска с
// этим идентификатором.
//
// Материал без идентификатора выпуском семейства не бывает — запись выпуска
// ключуется идентификатором, — поэтому хранилище о нём не спрашивается, и
// ответ «нет». Это не мягкий проход: такой материал судят отсечки по ключам
// (`Revoked`), а семейства, способного его отозвать, у него нет by construction.
func FamilyRevoked(ctx context.Context, r FamilyReader, jti string) (bool, error) {
	if jti == "" {
		return false, nil
	}
	return r.FamilyRevoked(ctx, jti)
}

// subjectClaims — утверждения, чьё значение служит ВТОРЫМ ключом отсечки.
//
// Перечень объявлен один раз и закрыт: имя, заведённое в составе утверждений и
// забытое здесь, дало бы клиента, чей отзыв не доезжает до предъявления, — и не
// доезжал бы он МОЛЧА, потому что «работает» и «не отозвано» выглядят одинаково.
//
// Субъекта мало. Отзыв КЛИЕНТА — снятие ключа, которым клиент себя
// аутентифицирует, — обязан снимать и уже выданные ИМ токены; иначе контроль
// действует на выдаче и не действует на предъявлении. Ключи не коллизят by
// construction: идентификаторы платформы глобально уникальны.
var subjectClaims = []string{
	// Клиент пользовательского токена.
	"kaname_user_token_id",
	// Клиент ключа служебной учётки.
	"kaname_sa_key_id",
}

// Подписанные утверждения происхождения Р4 (kaname#1186, ADR-0003).
// Объявлены константами пакета, чтобы AST-гейт `family_verdict_single_reader`
// статически сверял закрытый перечень читаемых правилом полей; совпадение с
// `internal/domain/principal_claims.go` проверяется модульным тестом.
const (
	claimSAKeyID          = "kaname_sa_key_id"
	claimAccountID        = "kaname_account_id"
	claimFedMode          = "kaname_fed_mode"
	claimFedProviderID    = "kaname_fed_provider_id"
	claimFedPolicyVersion = "kaname_fed_policy_version"
	claimFedSourceKeyID   = "kaname_fed_source_key_id"
)

// forwardKeys — ключи отсечки: субъект и закрытый перечень клиентов. Отсечка
// каждого действует ВПЕРЁД.
//
// Ключа СЕМЕЙСТВА среди них нет и быть не должно. Семейство выпуска правило
// узнаёт по записи выпуска (FamilyRevoked, по идентификатору выпуска), а не по
// утверждению токена: утверждение, несущее семейство, сделало бы отсечку по
// ключу вторым хранилищем решения о семействе со своим писателем и своей
// уборкой (kaname#319, решение К10 вариант А; гейт `internal/check`
// `TestFamilyVerdictHasOneReaderAndEverySurfaceAsksTheRule`).
func forwardKeys(claims jwt.MapClaims) []string {
	var out []string
	if sub, _ := claims["sub"].(string); sub != "" {
		out = append(out, sub)
	}
	for _, name := range subjectClaims {
		if v, ok := claims[name].(string); ok && v != "" {
			out = append(out, v)
		}
	}
	return out
}

// Revoked отвечает, отозван ли токен с этим составом утверждений: отсечкой по
// любому из его ключей либо отзывом семейства, которому принадлежит выпуск.
//
// Возвращаемая ошибка — ТРЕТИЙ исход, «спросить не смогли»: вызывающий обязан
// закрыться сам, а не читать её как «не отозван».
//
// Токен БЕЗ отметки выпуска считается отозванным. Он не сопоставим ни с какой
// отсечкой — ни с уже стоящей, ни с будущей, — поэтому принять его значило бы
// завести материал, который отозвать нечем; при сомнении отказ.
func Revoked(ctx context.Context, r Reader, claims jwt.MapClaims) (bool, error) {
	issued, err := claims.GetIssuedAt()
	if err != nil || issued == nil {
		return true, nil
	}
	forward := forwardKeys(claims)
	if len(forward) == 0 {
		// Материал, у которого НЕТ НИ ОДНОГО ключа отсечки, отозвать нечем — тем
		// же доводом, что и материал без отметки выпуска. Принять его значило бы
		// завести удостоверение, которое нельзя снять ни сейчас, ни потом.
		//
		// Асимметрия здесь была бы дефектом правила, а не поверхности: одна из
		// двух поверхностей несёт внешнее предусловие на непустой субъект, вторая
		// не несёт, и держалось бы правило свойством ЧУЖОГО пакета.
		return true, nil
	}
	for _, key := range forward {
		cutoff, found, err := r.RevokedBefore(ctx, key)
		if err != nil {
			return false, err
		}
		if !found {
			continue
		}
		// Отзыв действует ВПЕРЁД: выпущенное не позже момента отсечки
		// недействительно, выпущенное после — действительно. Иначе отзыв
		// означал бы вечную блокировку принципала, а не снятие выданного.
		//
		// ГРАНИЦА ВКЛЮЧАЮЩАЯ (kaname#171): токен с `iat`, РАВНЫМ отсечке,
		// отозван. Граница одна у всех читателей одной отсечки — у правила
		// выдачи (`revocationpolicy.Forbids`), у входа, у церемонии и у края
		// платформы (F4d-22: сессия, аутентифицировавшаяся ровно в момент
		// отсечки, отвергается). Строгая граница здесь оставила бы два ответа
		// на один вопрос. `iat` — целые секунды, округлённые вниз, отсечка —
		// микросекунды, поэтому «`iat` не позже отсечки» — не только
		// равенство, а всякий выпуск в секунду отсечки, в том числе после неё.
		// Такого выпуска наши полосы не делают: подписант кладёт `iat` строго
		// позже отсечки, по которой судила выдача (`tokensigner.Request.
		// IssuedAfter`, kaname#684), а не ослабляет эту границу.
		if !issued.Time.After(cutoff) {
			return true, nil
		}
	}
	// Отзыв СЕМЕЙСТВА моментом выпуска не судится: у отозванного семейства
	// законного нового выпуска нет, и токен, выпущенный после отметки отзыва
	// (опередивший гонку повтора), снимается так же, как выпущенный до неё.
	jti, _ := claims["jti"].(string)
	familyRevoked, err := FamilyRevoked(ctx, r, jti)
	if err != nil || familyRevoked {
		return familyRevoked, err
	}
	sub, _ := claims["sub"].(string)
	kind, hasKind := claims[domain.ClaimPrincipalType]
	// У токена реестра без полей принципала есть ключ служебной учётки.
	// Анонимный выпуск этого поля не несёт.
	key, _ := claims[domain.ClaimSAKeyID].(string)
	if kind == string(domain.SubjectTypeServiceAccount) || (!hasKind && key != "") {
		// Отсечка выше сохраняет отзыв после повторного включения. Текущее
		// состояние отдельно закрывает выдачу, совпавшую с отключением.
		id, hasID := claims[domain.ClaimPrincipalID]
		if sub == "" || ((hasKind || hasID) && id != sub) {
			return true, nil
		}
		enabled, err := r.ServiceAccountEnabled(ctx, sub)
		if err != nil {
			return false, err
		}
		if !enabled {
			return true, nil
		}
		return federationChainRevoked(ctx, r, sub, claims)
	}
	// Субъект — человек с неподтверждённым ТЕКУЩИМ адресом: токен
	// недействителен на предъявлении, пока адрес не подтверждён, и снова
	// действителен после — до своего срока и своих отсечек (Р5а). Отсечкой это
	// не записывается: отсечка не покрыла бы выданного до посадки и была бы
	// вторым выражением одного факта.
	admitted, err := admission.ID(ctx, r, sub)
	if err != nil {
		return false, err
	}
	if !admitted {
		return true, nil
	}
	return federationChainRevoked(ctx, r, sub, claims)
}

func federationChainRevoked(ctx context.Context, r Reader, sub string, claims jwt.MapClaims) (bool, error) {
	// Происхождение Р4: если токен помечен признаком федерации нагрузок,
	// проверяем всю цепочку (provider -> policy -> key -> binding -> credential -> SA)
	// на primary. Неполные, невалидные или неизвестные поля происхождения
	// закрываются fail-closed (revoked=true).
	if rawMode, hasFed := claims[claimFedMode]; hasFed {
		ref, ok := extractFederationChainRef(sub, rawMode, claims)
		if !ok {
			return true, nil
		}
		active, ferr := r.FederationChainActive(ctx, ref)
		if ferr != nil {
			return false, ferr
		}
		if !active {
			return true, nil
		}
	}
	return false, nil
}

func extractFederationChainRef(sub string, rawMode any, claims jwt.MapClaims) (workloadfed.ChainRef, bool) {
	mode, _ := rawMode.(string)
	if mode != workloadfed.ModeR4ProviderRef || sub == "" {
		return workloadfed.ChainRef{}, false
	}
	providerID, _ := claims[claimFedProviderID].(string)
	sourceKeyID, _ := claims[claimFedSourceKeyID].(string)
	credentialID, _ := claims[claimSAKeyID].(string)
	accountID, _ := claims[claimAccountID].(string)
	policyVersion, ok := parsePositiveInt64Claim(claims[claimFedPolicyVersion])
	if !ok || providerID == "" || sourceKeyID == "" || credentialID == "" || accountID == "" {
		return workloadfed.ChainRef{}, false
	}
	return workloadfed.ChainRef{
		Mode:          mode,
		ProviderID:    providerID,
		PolicyVersion: policyVersion,
		SourceKeyID:   sourceKeyID,
		CredentialID:  credentialID,
		SvaID:         sub,
		AccountID:     accountID,
	}, true
}

func parsePositiveInt64Claim(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, x >= 1
	case int:
		return int64(x), x >= 1
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x || x < 1 || x > float64(math.MaxInt64) {
			return 0, false
		}
		return int64(x), true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil && n >= 1
	case string:
		n, err := strconv.ParseInt(x, 10, 64)
		return n, err == nil && n >= 1
	default:
		return 0, false
	}
}
