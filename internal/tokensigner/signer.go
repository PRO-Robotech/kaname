// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package tokensigner — подписант токенов платформы (задача kacho#897).
//
// # Что этот подписант производит
//
// Наш токен для наших поверхностей. Все три величины, которые в токене выбирают
// сторону, — алгоритм, адресат и идентификатор ключа — выбираем МЫ.
//
// # Почему он отдельный от подписи утверждения, которая в дереве уже есть
//
// Существующая подпись производит утверждение для третьей стороны ПОД ЕЁ ЖЕ
// регистрацией: алгоритм, адресат и идентификатор ключа там выбраны тем, кому
// утверждение предъявляется, и меняются вместе с его требованиями. Сведение
// двух вещей, у которых форму диктуют разные стороны, к одной реализации —
// унификация по более широкой семантике: следующее изменение чужих требований
// пришло бы в наш подписант. Общей делается ПОЛИТИКА (перечень допустимых
// алгоритмов, запрет `alg=none`, форма заголовка, требование `kid`), а не
// подписывающая функция.
//
// # Часы — вход, и они ОДНИ на все реплики
//
// Источник времени передаётся, а не берётся из окружения. Без этого сценарии
// расхождения часов недетерминированы, а детерминизм входа — условие того,
// чтобы проба вообще могла упасть предсказуемо.
//
// `iat` сравнивается с отсечкой отзыва (`tokenrevocation`), которую ставит
// первичная база. В работе службы тот же оператор БД читает текущий ключ
// и момент для `iat`. После ожидания отсечки снимок читается целиком заново.
package tokensigner

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// Отказы выпуска. Каждый — ОТДЕЛЬНЫЙ, потому что вызывающий на них отвечает
// по-разному, а «одна ошибка на всё» превращает разбор в чтение прозы.
var (
	// ErrExpiryRequired — выпуск без срока либо со сроком в прошлом.
	// Обязательность срока стоит НА ВЫПУСКЕ, а не оставлена проверяющему:
	// токен без срока не должен существовать вовсе.
	ErrExpiryRequired = errors.New("tokensigner: token must carry an expiry")
	// ErrTTLAboveCeiling — запрошенный срок сверх объявленного потолка.
	// Потолок — слагаемое арифметики отсрочки снятия ключа; молчаливое
	// урезание сделало бы это слагаемое неизвестным вызывающему.
	ErrTTLAboveCeiling = errors.New("tokensigner: requested lifetime exceeds the declared ceiling")
	// ErrAudienceRequired — незаданный адресат означает «любой».
	ErrAudienceRequired = errors.New("tokensigner: token must name its audience")
	// ErrSubjectRequired — токен, не называющий, за кого он говорит, не
	// адресуется отзывом.
	ErrSubjectRequired = errors.New("tokensigner: token must name its subject")
	// ErrTokenTypeRequired — тип объявляется, потому что проверяющий его
	// требует; токен без типа не прошёл бы собственную приёмную сторону.
	ErrTokenTypeRequired = errors.New("tokensigner: token must declare its type")
	// ErrEmptyConfirmation — привязка запрошена и не заполнена. Токен с
	// пустым отпечатком выглядел бы привязанным и не был бы им.
	ErrEmptyConfirmation = errors.New("tokensigner: confirmation was requested but carries no thumbprint")
	// ErrNoSigningKey — подписывающего ключа нет. Отказ, а не подпись
	// умолчанием.
	ErrNoSigningKey = errors.New("tokensigner: no signing key")
	// ErrClockUnavailable — источник момента выпуска не ответил либо ответил
	// нулевым моментом. Отказ, а не подпись другими часами.
	ErrClockUnavailable = errors.New("tokensigner: issue moment unavailable")
	// ErrIssueMomentNotAfterCutoff — момент выпуска в целых секундах не лёг
	// строго позже отсечки, по которой выдача вынесла вердикт
	// ([Request.IssuedAfter]): отсечка позже момента источника больше чем на
	// секунду либо источник за ожидание не дошёл до следующей секунды. Отказ, а
	// не токен, который правило отзыва снимет первым же предъявлением.
	ErrIssueMomentNotAfterCutoff = errors.New("tokensigner: issue moment does not fall after the cutoff the issuance was judged by")
)

// cutoffWaitCeiling — дольше этого выпуск не ждёт секунды позже отсечки: при
// отсечке не позже момента источника ожидание не длиннее одной секунды
// (`iat` округляется вниз до целой секунды), а большее значит, что отсечка
// стоит впереди часов источника, и ждать её — не наше дело.
const cutoffWaitCeiling = time.Second

// Clock — источник момента выпуска (`iat`, `nbf` и отсчёт `exp`).
//
// Форма та же, что у порта моментов правила отсечки
// (`revocationpolicy.Clock`), и это требование: корень подаёт сюда тот же
// источник, что писателям отсечки (kaname#589).
type Clock interface {
	Now(ctx context.Context) (time.Time, error)
}

// SigningMaterial — подписной материал, отданный ключницей: приватная половина
// уже развёрнута, алгоритм закреплён за ключом.
type SigningMaterial struct {
	KID           domain.KeyID
	Algorithm     domain.SigningAlgorithm
	PrivateKeyPEM []byte
	PublicKeyPEM  string
}

// KeyProvider — порт ключницы. Определён здесь, у вызывающего, а реализован
// адаптером: подписант не знает ни про базу, ни про обёртку.
type KeyProvider interface {
	ActiveSigningKey(ctx context.Context) (SigningMaterial, error)
}

// SigningSnapshot связывает текущий ключ с моментом, когда его выбрало хранилище.
type SigningSnapshot struct {
	Material SigningMaterial
	TakenAt  time.Time
}

// KeySnapshotProvider читает ключ и время в одном снимке хранилища и проверяет
// статус подписавшего ключа перед возвратом результата.
type KeySnapshotProvider interface {
	ActiveSigningSnapshot(ctx context.Context) (SigningSnapshot, error)
	CheckSigningKey(ctx context.Context, kid domain.KeyID) error
}

// Confirmation — привязка токена к ключу владельца.
//
// Значение берётся из ПРЕДЪЯВЛЕННОГО при выдаче материала — отпечатка ключа
// доказательства владения либо отпечатка клиентского сертификата — и никогда
// не выдумывается подписантом.
type Confirmation struct {
	// JKT — отпечаток ключа доказательства владения (RFC 9449).
	JKT string
	// X5TS256 — отпечаток клиентского сертификата (RFC 8705).
	X5TS256 string
}

func (c Confirmation) empty() bool { return c.JKT == "" && c.X5TS256 == "" }

// Request — вход выпуска.
type Request struct {
	Subject   string
	Audience  []string
	TokenType string
	TTL       time.Duration
	// NotAfter — граница, позже которой срок токена лечь НЕ ВПРАВЕ. Нулевое
	// значение — «границы нет», и срок равен запрошенному.
	//
	// Граница — вход подписанта, а не пересчёт вызывающего в TTL: вызывающий,
	// переведший границу в срок по СВОИМ часам, разошёлся бы с отметкой выпуска
	// подписанта на время между двумя чтениями часов, и exp лёг бы позже границы
	// ровно тогда, когда эти чтения разделяет смена секунды. Срок токена —
	// меньшее из запрошенного и границы; граница, уже прошедшая к секунде
	// выпуска, — отказ ErrExpiryRequired, а не токен нулевого срока.
	NotAfter time.Time
	// IssuedAfter — отсечка, по которой выдача вынесла вердикт «выдавать»
	// (`revocationpolicy.AtIssuance`, kaname#684): `iat` обязан лечь СТРОГО
	// позже неё. Нулевое значение — условия нет.
	//
	// Отсечка — микросекунды общего источника, `iat` — целые секунды того же
	// источника, округлённые вниз, граница правила отзыва включающая. Без этого
	// условия токен, выпущенный в секунду отсечки после неё, рождался бы
	// отозванным: выдача его пропускала, предъявление отвергало. Подписант,
	// застав такую секунду, ждёт следующей (не дольше секунды) и читает момент
	// источника заново; иначе — ErrIssueMomentNotAfterCutoff.
	IssuedAfter time.Time
	// Confirmation — привязка. nil означает «не запрашивали», и это законно
	// для человеческого принципала.
	Confirmation *Confirmation
	// Claims — дополнительные утверждения контура. Зарезервированные имена
	// отсюда не берутся: состав, на котором держится проверка, собирает
	// подписант, а не вызывающий.
	Claims map[string]any
}

// Token — выпущенный токен.
//
// IssuedAt и ExpiresAt — ровно те `iat` и `exp`, что легли в токен: в целых
// секундах. Отданная величина с долей секунды, которой в токене нет, расходилась
// бы с тем, что увидит проверяющий, и срок, посчитанный вызывающим по ней, был бы
// длиннее срока самого токена.
type Token struct {
	Token     string
	KID       domain.KeyID
	JTI       string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// Config — настройка подписанта. Каждое поле ОБЯЗАТЕЛЬНО: незаданное здесь
// означало бы «не сужаем», а не «по умолчанию».
type Config struct {
	Issuer      string
	Clock       Clock
	MaxTokenTTL time.Duration
}

// SnapshotConfig настраивает выпуск по снимку ключа. IssueTimeout ограничивает
// всю операцию, включая ожидание секунды после отсечки и подпись.
type SnapshotConfig struct {
	Issuer       string
	MaxTokenTTL  time.Duration
	IssueTimeout time.Duration
}

// Signer — подписант.
type Signer struct {
	issuer       string
	maxTokenTTL  time.Duration
	issueTimeout time.Duration
	read         func(context.Context) (SigningSnapshot, error)
	check        func(context.Context, domain.KeyID) error
}

// New строит подписанта для отдельно поданных ключа и часов.
func New(cfg Config, keys KeyProvider) (*Signer, error) {
	switch {
	case cfg.Issuer == "":
		return nil, fmt.Errorf("tokensigner: issuer is required")
	case cfg.Clock == nil:
		return nil, fmt.Errorf("tokensigner: clock is required (time source is an input, not the environment)")
	case cfg.MaxTokenTTL <= 0:
		return nil, fmt.Errorf("tokensigner: max token lifetime must be declared as a positive number")
	case keys == nil:
		return nil, fmt.Errorf("tokensigner: key provider is required")
	}
	return &Signer{issuer: cfg.Issuer, maxTokenTTL: cfg.MaxTokenTTL, read: func(ctx context.Context) (SigningSnapshot, error) {
		mat, err := keys.ActiveSigningKey(ctx)
		if err != nil {
			return SigningSnapshot{}, fmt.Errorf("%w: %w", ErrNoSigningKey, err)
		}
		at, err := cfg.Clock.Now(ctx)
		if err != nil {
			return SigningSnapshot{}, fmt.Errorf("%w: %w", ErrClockUnavailable, err)
		}
		return SigningSnapshot{Material: mat, TakenAt: at}, nil
	}}, nil
}

// NewFromKeySnapshot строит подписанта сервиса. Момент выпуска берётся из
// того же снимка, что и ключ, и использовать просроченную попытку нельзя.
func NewFromKeySnapshot(cfg SnapshotConfig, keys KeySnapshotProvider) (*Signer, error) {
	switch {
	case cfg.Issuer == "":
		return nil, fmt.Errorf("tokensigner: issuer is required")
	case cfg.MaxTokenTTL <= 0:
		return nil, fmt.Errorf("tokensigner: max token lifetime must be declared as a positive number")
	case cfg.IssueTimeout <= 0:
		return nil, fmt.Errorf("tokensigner: issue timeout must be positive")
	case keys == nil:
		return nil, fmt.Errorf("tokensigner: key snapshot provider is required")
	}
	return &Signer{
		issuer: cfg.Issuer, maxTokenTTL: cfg.MaxTokenTTL, issueTimeout: cfg.IssueTimeout,
		read: func(ctx context.Context) (SigningSnapshot, error) {
			snapshot, err := keys.ActiveSigningSnapshot(ctx)
			if err != nil {
				return SigningSnapshot{}, fmt.Errorf("%w: %w", ErrNoSigningKey, err)
			}
			return snapshot, nil
		},
		check: keys.CheckSigningKey,
	}, nil
}

// MaxTokenTTL возвращает объявленный потолок срока. Читается арифметикой
// отсрочки снятия ключа — она берёт слагаемое отсюда, а не из своей копии.
func (s *Signer) MaxTokenTTL() time.Duration { return s.maxTokenTTL }

// Issuer возвращает объявленного издателя.
func (s *Signer) Issuer() string { return s.issuer }

// Sign выпускает токен подписывающим ключом ключницы.
func (s *Signer) Sign(ctx context.Context, req Request) (Token, error) {
	if err := validate(req, s.maxTokenTTL); err != nil {
		return Token{}, err
	}
	var deadline time.Time
	if s.issueTimeout > 0 {
		deadline = time.Now().Add(s.issueTimeout)
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	snapshot, err := s.issueSnapshot(ctx, req.IssuedAfter)
	if err != nil {
		return Token{}, err
	}
	mat := snapshot.Material
	now := snapshot.TakenAt.Truncate(time.Second)
	method, err := signingMethod(mat.Algorithm)
	if err != nil {
		return Token{}, err
	}
	key, err := parsePrivateKey(mat.Algorithm, mat.PrivateKeyPEM)
	if err != nil {
		return Token{}, err
	}

	exp := now.Add(req.TTL)
	if !req.NotAfter.IsZero() && exp.After(req.NotAfter) {
		exp = req.NotAfter.UTC()
	}
	// Утверждения несут целые секунды; срок округляется ВНИЗ — к границе, а не
	// за неё.
	exp = exp.Truncate(time.Second)
	if !exp.After(now) {
		if req.NotAfter.IsZero() {
			return Token{}, fmt.Errorf("%w: lifetime %s rounds down to no whole second", ErrExpiryRequired, req.TTL)
		}
		return Token{}, fmt.Errorf("%w: the declared bound %s leaves no whole second at issue time %s",
			ErrExpiryRequired, req.NotAfter.UTC().Format(time.RFC3339Nano), now.Format(time.RFC3339))
	}
	jti := ids.NewID("tok")

	claims := jwt.MapClaims{}
	// Дополнительные утверждения кладутся ПЕРВЫМИ, поэтому ни одно из них не
	// может переписать состав, на котором держится проверка.
	for k, v := range req.Claims {
		claims[k] = v
	}
	claims["iss"] = s.issuer
	claims["sub"] = req.Subject
	claims["aud"] = req.Audience
	claims["iat"] = now.Unix()
	claims["nbf"] = now.Unix()
	claims["exp"] = exp.Unix()
	claims["jti"] = jti
	if req.Confirmation != nil {
		cnf := map[string]any{}
		if req.Confirmation.JKT != "" {
			cnf["jkt"] = req.Confirmation.JKT
		}
		if req.Confirmation.X5TS256 != "" {
			cnf["x5t#S256"] = req.Confirmation.X5TS256
		}
		claims["cnf"] = cnf
	}

	tok := jwt.NewWithClaims(method, claims)
	tok.Header["kid"] = string(mat.KID)
	tok.Header["typ"] = req.TokenType

	if err := checkSigningDeadline(ctx, deadline); err != nil {
		return Token{}, err
	}
	raw, err := tok.SignedString(key)
	if err != nil {
		// Причина не пересказывается наружу: наружу уходит опознавательное
		// слово, подробность — вызывающему в журнал.
		return Token{}, fmt.Errorf("tokensigner: sign: %w", err)
	}
	if err := checkSigningDeadline(ctx, deadline); err != nil {
		return Token{}, err
	}
	if s.check != nil {
		if err := s.check(ctx, mat.KID); err != nil {
			return Token{}, fmt.Errorf("%w: %w", ErrNoSigningKey, err)
		}
		if err := checkSigningDeadline(ctx, deadline); err != nil {
			return Token{}, err
		}
	}
	return Token{Token: raw, KID: mat.KID, JTI: jti, IssuedAt: now, ExpiresAt: exp}, nil
}

func checkSigningDeadline(ctx context.Context, deadline time.Time) error {
	// Монотонная составляющая ограничивает задержку, даже когда таймер
	// контекста ещё не обработан после приостановки процесса.
	if !deadline.IsZero() && time.Until(deadline) <= 0 {
		return fmt.Errorf("%w: signing window elapsed: %w", ErrClockUnavailable, context.DeadlineExceeded)
	}
	return ctx.Err()
}

func validate(req Request, ceiling time.Duration) error {
	if req.TTL <= 0 {
		return ErrExpiryRequired
	}
	if req.TTL > ceiling {
		return fmt.Errorf("%w: %s > %s", ErrTTLAboveCeiling, req.TTL, ceiling)
	}
	if req.Subject == "" {
		return ErrSubjectRequired
	}
	if len(req.Audience) == 0 {
		return ErrAudienceRequired
	}
	for _, a := range req.Audience {
		if a == "" {
			return ErrAudienceRequired
		}
	}
	if req.TokenType == "" {
		return ErrTokenTypeRequired
	}
	if req.Confirmation != nil && req.Confirmation.empty() {
		return ErrEmptyConfirmation
	}
	return nil
}

// signingMethod переводит закреплённый за ключом алгоритм в метод подписи.
//
// Словарь ЗАКРЫТ: алгоритм вне него — отказ, а не «подписать чем-нибудь».
func signingMethod(alg domain.SigningAlgorithm) (jwt.SigningMethod, error) {
	switch alg {
	case domain.SigningAlgRS256:
		return jwt.SigningMethodRS256, nil
	case domain.SigningAlgES256:
		return jwt.SigningMethodES256, nil
	case domain.SigningAlgEdDSA:
		return jwt.SigningMethodEdDSA, nil
	default:
		return nil, fmt.Errorf("tokensigner: signing algorithm %q is not one of %v", alg, domain.SigningAlgorithms())
	}
}

func parsePrivateKey(alg domain.SigningAlgorithm, pemBytes []byte) (any, error) {
	switch alg {
	case domain.SigningAlgRS256:
		k, err := jwt.ParseRSAPrivateKeyFromPEM(pemBytes)
		if err != nil {
			return nil, fmt.Errorf("tokensigner: parse signing key: %w", err)
		}
		return k, nil
	case domain.SigningAlgES256:
		k, err := jwt.ParseECPrivateKeyFromPEM(pemBytes)
		if err != nil {
			return nil, fmt.Errorf("tokensigner: parse signing key: %w", err)
		}
		return k, nil
	case domain.SigningAlgEdDSA:
		k, err := jwt.ParseEdPrivateKeyFromPEM(pemBytes)
		if err != nil {
			return nil, fmt.Errorf("tokensigner: parse signing key: %w", err)
		}
		return k, nil
	default:
		return nil, fmt.Errorf("tokensigner: signing algorithm %q is not one of %v", alg, domain.SigningAlgorithms())
	}
}

type cutoffWaitGuardKey struct{}

// WithCutoffWaitGuard supplies the check for whether signing may wait for a
// later second. A request that owns a transaction must obtain a fresh snapshot
// and either sign immediately or return the usual cutoff error.
func WithCutoffWaitGuard(ctx context.Context, canWait func() bool) context.Context {
	return context.WithValue(ctx, cutoffWaitGuardKey{}, canWait)
}

// WaitForIssueSecond waits at most one second based on a clock sample. The
// receiver's monotonic clock only schedules the timer. Issuance must still
// confirm the boundary using a fresh sample from the signing source.
func WaitForIssueSecond(ctx context.Context, after, sampledAt, receivedAt time.Time) error {
	if after.IsZero() || sampledAt.Truncate(time.Second).After(after) {
		return nil
	}
	wait := after.Truncate(time.Second).Add(time.Second).Sub(sampledAt)
	if wait > cutoffWaitCeiling {
		return fmt.Errorf("%w: cutoff %s is %s ahead of the issue moment %s",
			ErrIssueMomentNotAfterCutoff, after.UTC().Format(time.RFC3339Nano), wait, sampledAt.Format(time.RFC3339Nano))
	}
	if remaining := wait - time.Since(receivedAt); remaining > 0 {
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: waiting for the second after the cutoff: %w", ErrIssueMomentNotAfterCutoff, err)
	}
	return nil
}

// issueSnapshot берёт ключ для секунды выпуска строго позже отсечки. После
// ожидания перечитывается и ключ: сосед мог успеть передать подпись.
func (s *Signer) issueSnapshot(ctx context.Context, after time.Time) (SigningSnapshot, error) {
	snapshot, err := s.readSnapshot(ctx)
	if err != nil {
		return SigningSnapshot{}, err
	}
	if after.IsZero() || snapshot.TakenAt.Truncate(time.Second).After(after) {
		return snapshot, nil
	}
	canWait, _ := ctx.Value(cutoffWaitGuardKey{}).(func() bool)
	if canWait == nil || canWait() {
		if err := WaitForIssueSecond(ctx, after, snapshot.TakenAt, time.Now()); err != nil {
			return SigningSnapshot{}, err
		}
		snapshot, err = s.readSnapshot(ctx)
		if err != nil {
			return SigningSnapshot{}, err
		}
	}
	if !snapshot.TakenAt.Truncate(time.Second).After(after) {
		return SigningSnapshot{}, fmt.Errorf("%w: the source moment %s is still not after the cutoff %s",
			ErrIssueMomentNotAfterCutoff, snapshot.TakenAt.Format(time.RFC3339Nano), after.UTC().Format(time.RFC3339Nano))
	}
	return snapshot, nil
}

func (s *Signer) readSnapshot(ctx context.Context) (SigningSnapshot, error) {
	snapshot, err := s.read(ctx)
	if err != nil {
		return SigningSnapshot{}, err
	}
	if snapshot.TakenAt.IsZero() {
		return SigningSnapshot{}, fmt.Errorf("%w: zero moment", ErrClockUnavailable)
	}
	snapshot.TakenAt = snapshot.TakenAt.UTC()
	return snapshot, nil
}
