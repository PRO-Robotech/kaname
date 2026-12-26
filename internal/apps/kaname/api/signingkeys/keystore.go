// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package signingkeys — ключница подписных ключей платформы (задача kacho#897).
//
// # Что здесь решается, а что только выражается
//
// Инвариант «подписывает ровно один» здесь НЕ решается: его держит частичный
// уникальный индекс хранилища (ban #10). Этот пакет выражает жизненный цикл
// ключа — порождение, публикация, вступление в подпись, вывод, снятие и
// отдельный глагол объявления ключа утёкшим — и следит, чтобы порядок
// «в наборе → подписывает» выполнялся ПО ПОСТРОЕНИЮ: ключ рождается уже
// опубликованным.
//
// # Почему у «выведен» и «скомпрометирован» разные глаголы
//
// Первый оставляет ключ в наборе на отсрочку, и подписанные им токены доживают
// свой срок. Второй снимает его немедленно, отвергая живые токены. Это решения
// разной цены, и глагол, делающий и то и другое, лишает второе решение его цены.
//
// # Приватный материал не покидает процесс
//
// Ни в журнале, ни в тексте ошибки, ни в снятых величинах, ни в ответе.
// Требование усилено формой: публикуемый тип домена не имеет поля для
// приватной половины, поэтому «не заполнили» держит компилятор, а не внимание.
package signingkeys

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/signingkeygen"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
)

// ErrWrappingKeyMismatch — предъявленный ключ обёртки не разворачивает то, что
// в ключнице уже записано.
//
// Отдельный сентинел, а не общий отказ: вызывающий обязан отличать «ключ
// обёртки не тот» от «хранилище недоступно». Первое повтором не лечится и
// означает потерю материала; второе — временно.
var ErrWrappingKeyMismatch = errors.New("signingkeys: the wrapping key does not open the stored signing keys")

// ErrSignerChanged — между выбором и передачей изменилось её предусловие:
// подписывающий сменился либо срок ротации больше не наступил.
var ErrSignerChanged = errors.New("signingkeys: the signing key changed before the hand-over")

// ErrNoSignerAfterCompromise — ЧАСТИЧНЫЙ исход реакции на утечку: утёкший ключ
// из набора снят, завести замену не удалось, и подписывающего нет — это
// ПРОЧИТАНО после отказа замены, а не выведено из него, — служба не подписывает.
//
// Отдельный сентинел, потому что вызывающий обязан отличить его от отказа
// снятия: снятие здесь СОСТОЯЛОСЬ и не откатывается, а повтор той же команды
// довершает замену.
var ErrNoSignerAfterCompromise = errors.New("signingkeys: the compromised key left the key set, but no replacement signs")

// ErrSignerUnknownAfterCompromise — утёкший ключ из набора снят, а подписывает
// ли служба, НЕ УСТАНОВЛЕНО: чтение подписывающего отказало сбоем хранилища
// либо вызов кончился, пока заводилась замена.
//
// Отдельный сентинел, а не ErrNoSignerAfterCompromise: «подписывающего нет» и
// «о подписывающем не известно» чинятся одинаково — повтором, — но говорят
// оператору разное, и первое при втором было бы ложью о службе, которая,
// возможно, подписывает. Снятие и здесь СОСТОЯЛОСЬ и не откатывается.
var ErrSignerUnknownAfterCompromise = errors.New("signingkeys: the compromised key left the key set, but whether a key signs is not established")

// KeyReader — читающий порт ключницы (CQRS-разделение: читатель отдельно от
// писателя, потому что публикатор читает и не пишет никогда).
type KeyReader interface {
	Get(ctx context.Context, kid domain.KeyID) (domain.SigningKeyRecord, error)
	Active(ctx context.Context) (domain.SigningKeyRecord, error)
	ActiveSnapshot(ctx context.Context) (domain.SigningKeyRecord, time.Time, error)
	CheckSigningKey(ctx context.Context, kid domain.KeyID) error
	// RotationCandidate возвращает пустой kid, пока срок ротации не подошёл по часам хранилища.
	RotationCandidate(ctx context.Context, lead time.Duration) (domain.KeyID, error)
	KeySet(ctx context.Context) ([]domain.SigningKeyRecord, error)
	PublishedSet(ctx context.Context) ([]domain.PublishedKey, error)
}

// KeyWriter — переходы ключницы. Время переходов и отсечки определяет хранилище.
type KeyWriter interface {
	Publish(ctx context.Context, key domain.PublishedKey, wrapped []byte, lifetime time.Duration) (notAfter time.Time, err error)
	Activate(ctx context.Context, kid domain.KeyID) error
	// ReplaceActive сверяет действующего и срок под блокировками. Нулевой запас
	// означает ручную передачу, положительный — ротацию по сроку.
	ReplaceActive(ctx context.Context, next, expected domain.KeyID, rotationLead time.Duration) (retiredAt time.Time, err error)
	Retire(ctx context.Context, kid domain.KeyID) (retiredAt time.Time, err error)
	Compromise(ctx context.Context, kid domain.KeyID) error
	ObserveRetirements(ctx context.Context) error
	// Sweep применяет ограниченную партию доступных переходов по общим часам.
	Sweep(ctx context.Context, strandedAfter, removalGrace time.Duration) ([]domain.SigningKeySweepChange, error)
}

// Wrapper — обёртка приватной половины.
type Wrapper interface {
	Wrap(plain []byte) ([]byte, error)
	Unwrap(wrapped []byte) ([]byte, error)
}

// Config — настройка ключницы. Каждое поле обязательно.
type Config struct {
	// Algorithm — алгоритм подписи, закрепляемый за порождаемым ключом.
	Algorithm domain.SigningAlgorithm
	// KeyLifetime — срок ключа.
	KeyLifetime time.Duration
	// RemovalGrace — отсрочка снятия ключа с момента наблюдения зафиксированного
	// вывода. Величина вычислена политикой срока выпущенного токена и кэша JWKS.
	RemovalGrace time.Duration
	// RotationLead — за сколько до объявленного срока подписывающего подпись
	// переходит к новому ключу (RotateIfDue). Строго меньше срока ключа:
	// иначе ключ ротировался бы на каждом проходе.
	RotationLead time.Duration
	// HandoverLimit — предел пути «порождение ключа → передача ему подписи»
	// (Rotate и передача от подписывающего). Ключница ставит его САМА, поверх
	// предела вызывающего: у обеспечения подписывающего при старте своего
	// предела нет, а без предела у передачи «застрявший ключ» неопределим.
	HandoverLimit time.Duration
	// StrandedAfter — возраст опубликованного ключа, после которого сметатель
	// выводит его как застрявший: передача ему подписи уже не состоится.
	// Строго больше HandoverLimit — запас покрывает фиксацию, дошедшую до
	// сервера позже отмены у клиента. Опубликованный ключ иного будущего, чем
	// передача в пределах HandoverLimit, не имеет: заблаговременной публикации
	// ключа до его подписи здесь нет, и заводящий её обязан учесть её здесь.
	StrandedAfter time.Duration
	Logger        *slog.Logger
}

// abandonLimit ограничивает условный вывод кандидата. В фоновом раунде также
// действует его дедлайн. Оставшийся PUBLISHED подхватывает сметатель после
// StrandedAfter.
const abandonLimit = 10 * time.Second

// handoverLimitExpired — причина отмены, когда кончился предел передачи САМОЙ
// ключницы, а не вызывающего: отказ хранилища на отменённом запросе приезжает
// кодом состояния сервера и о сроке не говорит.
type handoverLimitExpired struct{ limit time.Duration }

func (e handoverLimitExpired) Error() string {
	return fmt.Sprintf("signingkeys: the hand-over limit %s expired", e.limit)
}

// Stats — наблюдаемость ключницы: по счётчику на каждый исход.
//
// «Ноль порождений за всё время жизни» обязано быть отличимо от «ключница не
// исполнялась»: величины печатаются всегда, включая нулевые.
type Stats struct {
	Generated   uint64
	Activated   uint64
	Retired     uint64
	Removed     uint64
	Compromised uint64
	Failures    uint64
	// Sweeps — ЗАВЕРШЁННЫЕ проходы сметателя, включая проходы без единого
	// снятия. Без этой величины «снимать было нечего» и «сметатель не ходит»
	// дают одинаковый ноль снятий.
	Sweeps uint64
}

// String — вид величин для журнала и проб. Приватного материала здесь нет и
// быть не может: у структуры нет поля, куда его положить.
func (s Stats) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "generated=%d activated=%d retired=%d removed=%d compromised=%d failures=%d sweeps=%d",
		s.Generated, s.Activated, s.Retired, s.Removed, s.Compromised, s.Failures, s.Sweeps)
	return b.String()
}

// Keystore — ключница.
type Keystore struct {
	cfg     Config
	reader  KeyReader
	writer  KeyWriter
	wrapper Wrapper
	logger  *slog.Logger

	generated   atomic.Uint64
	activated   atomic.Uint64
	retired     atomic.Uint64
	removed     atomic.Uint64
	compromised atomic.Uint64
	failures    atomic.Uint64
	sweeps      atomic.Uint64
}

// New строит ключницу. Неполная настройка — отказ построения: ключница,
// собранная наполовину, порождала бы ключи, которыми нельзя подписать.
func New(cfg Config, reader KeyReader, writer KeyWriter, wrapper Wrapper) (*Keystore, error) {
	if _, err := domain.ParseSigningAlgorithm(string(cfg.Algorithm)); err != nil {
		return nil, fmt.Errorf("signingkeys: %w", err)
	}
	switch {
	case cfg.KeyLifetime <= 0:
		return nil, fmt.Errorf("signingkeys: key lifetime must be declared as a positive number")
	case cfg.RemovalGrace <= 0:
		return nil, fmt.Errorf("signingkeys: removal grace must be declared as a positive number")
	case cfg.RotationLead <= 0:
		return nil, fmt.Errorf("signingkeys: rotation lead must be declared as a positive number")
	case cfg.KeyLifetime <= cfg.RotationLead:
		return nil, fmt.Errorf("signingkeys: key lifetime %s must exceed the rotation lead %s — "+
			"otherwise every pass would rotate the signing key", cfg.KeyLifetime, cfg.RotationLead)
	case cfg.HandoverLimit <= 0:
		return nil, fmt.Errorf("signingkeys: hand-over limit must be declared as a positive number")
	case cfg.StrandedAfter <= cfg.HandoverLimit:
		return nil, fmt.Errorf("signingkeys: stranded age %s must exceed the hand-over limit %s — "+
			"otherwise the sweeper could retire a key whose hand-over is still under way", cfg.StrandedAfter, cfg.HandoverLimit)
	case reader == nil || writer == nil || wrapper == nil:
		return nil, fmt.Errorf("signingkeys: reader, writer and wrapper are all required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Keystore{cfg: cfg, reader: reader, writer: writer, wrapper: wrapper, logger: logger}, nil
}

// Stats возвращает снятые величины.
func (k *Keystore) Stats() Stats {
	return Stats{
		Generated:   k.generated.Load(),
		Activated:   k.activated.Load(),
		Retired:     k.retired.Load(),
		Removed:     k.removed.Load(),
		Compromised: k.compromised.Load(),
		Failures:    k.failures.Load(),
		Sweeps:      k.sweeps.Load(),
	}
}

// Generate порождает ключ и кладёт его в набор в состоянии PUBLISHED.
//
// Ключ рождается УЖЕ ОПУБЛИКОВАННЫМ, поэтому порядок «в наборе раньше, чем им
// подписан первый токен» верен по построению: состояния, в котором ключ
// подписывает, а в наборе его нет, схема не допускает.
func (k *Keystore) Generate(ctx context.Context) (domain.PublishedKey, error) {
	mat, err := signingkeygen.Generate(k.cfg.Algorithm)
	if err != nil {
		k.failures.Add(1)
		return domain.PublishedKey{}, err
	}
	if err := signingkeygen.CheckStrength(k.cfg.Algorithm, mat.PublicKeyPEM); err != nil {
		k.failures.Add(1)
		return domain.PublishedKey{}, err
	}
	wrapped, err := k.wrapper.Wrap(mat.PrivateKeyPEM)
	if err != nil {
		k.failures.Add(1)
		// Причина обёртки наружу не пересказывается: она о материале.
		return domain.PublishedKey{}, fmt.Errorf("signingkeys: wrap generated key: %w", err)
	}
	kid, err := newKeyID()
	if err != nil {
		k.failures.Add(1)
		return domain.PublishedKey{}, err
	}
	pub := domain.PublishedKey{
		KID:          kid,
		Algorithm:    k.cfg.Algorithm,
		PublicKeyPEM: mat.PublicKeyPEM,
	}
	notAfter, err := k.writer.Publish(ctx, pub, wrapped, k.cfg.KeyLifetime)
	if err != nil {
		k.failures.Add(1)
		return domain.PublishedKey{}, fmt.Errorf("signingkeys: store generated key: %w", err)
	}
	k.generated.Add(1)
	// В журнал идёт идентификатор ключа и алгоритм — то, по чему оператор
	// связывает событие с ключом. Материала здесь нет.
	k.logger.Info("signing key generated", "kid", string(pub.KID), "alg", string(pub.Algorithm),
		"not_after", notAfter.UTC().Format(time.RFC3339))
	return pub, nil
}

// Activate делает названный ключ подписывающим.
func (k *Keystore) Activate(ctx context.Context, kid domain.KeyID) error {
	if err := k.writer.Activate(ctx, kid); err != nil {
		k.failures.Add(1)
		return err
	}
	k.activated.Add(1)
	k.logger.Info("signing key became the signer", "kid", string(kid))
	return nil
}

// Rotate порождает новый ключ и делает его подписывающим.
//
// Порядок здесь ЕДИНСТВЕННЫЙ возможный: порождение кладёт ключ в набор, и лишь
// потом он вступает в подпись. Обратный порядок не выражается — активировать
// нечего, пока строки нет. Порождение и передача идут под пределом передачи.
func (k *Keystore) Rotate(ctx context.Context) (domain.PublishedKey, error) {
	ctx, cancel := k.handoverContext(ctx)
	defer cancel()
	pub, err := k.Generate(ctx)
	if err != nil {
		return domain.PublishedKey{}, underHandoverLimit(ctx, err)
	}
	if err := k.Activate(ctx, pub.KID); err != nil {
		k.abandon(ctx, pub.KID)
		return domain.PublishedKey{}, underHandoverLimit(ctx, err)
	}
	return pub, nil
}

// handoverContext — контекст пути «порождение → передача»: предел ключницы
// поверх предела вызывающего. Создаётся ДО порождения: время порождения —
// отсчёт, от которого сметатель судит возраст ключа.
func (k *Keystore) handoverContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(ctx, k.cfg.HandoverLimit, handoverLimitExpired{limit: k.cfg.HandoverLimit})
}

// underHandoverLimit приписывает к отказу, что кончился предел передачи САМОЙ
// ключницы, — когда кончился именно он. Иные отказы проходят как есть.
func underHandoverLimit(ctx context.Context, err error) error {
	var expired handoverLimitExpired
	if errors.As(context.Cause(ctx), &expired) {
		return fmt.Errorf("%w: %w", expired, err)
	}
	return err
}

// rotateReplacing порождает ключ и передаёт ему подпись от `expected` —
// УСЛОВНО на то, что `expected` всё ещё подписывает.
//
// Порождение идёт первым по той же причине, что в Rotate: ключ рождается
// опубликованным и лишь потом вступает в подпись, — и под тем же пределом
// передачи. Попытка вывести кандидата после отказа подчиняется бюджету
// вызывающего пути.
func (k *Keystore) rotateReplacing(ctx context.Context, expected domain.KeyID, rotationLead time.Duration,
	abandon func(context.Context, domain.KeyID),
) (domain.PublishedKey, error) {
	ctx, cancel := k.handoverContext(ctx)
	defer cancel()
	pub, err := k.Generate(ctx)
	if err != nil {
		return domain.PublishedKey{}, underHandoverLimit(ctx, err)
	}
	retiredAt, err := k.writer.ReplaceActive(ctx, pub.KID, expected, rotationLead)
	if err != nil {
		abandon(ctx, pub.KID)
		if errors.Is(err, iamerr.ErrFailedPrecondition) {
			return domain.PublishedKey{}, fmt.Errorf("%w: %w", ErrSignerChanged, err)
		}
		k.failures.Add(1)
		return domain.PublishedKey{}, underHandoverLimit(ctx, err)
	}
	k.activated.Add(1)
	k.retired.Add(1)
	k.logger.Info("signing handed over to a new key", "kid", string(pub.KID), "retired_kid", string(expected),
		"retired_at", retiredAt.UTC().Format(time.RFC3339))
	return pub, nil
}

// abandon даёт ручным операциям и обеспечению ключа при старте собственный
// срок вывода после завершения вызова передачи.
func (k *Keystore) abandon(ctx context.Context, kid domain.KeyID) {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abandonLimit)
	defer cancel()
	k.retireAbandonedKey(actx, kid)
}

func (k *Keystore) abandonWithinDeadline(ctx context.Context, kid domain.KeyID) {
	if err := ctx.Err(); err != nil {
		k.logger.Warn("signing key hand-over ended; the sweeper will retire the key if it is still published",
			"kid", string(kid), "stranded_after", k.cfg.StrandedAfter.String(), "err", err.Error())
		return
	}
	actx, cancel := context.WithTimeout(ctx, abandonLimit)
	defer cancel()
	k.retireAbandonedKey(actx, kid)
}

// retireAbandonedKey выводит только PUBLISHED. Если фиксация дошла до сервера
// или сосед уже обработал ключ, условный переход оставляет их результат.
func (k *Keystore) retireAbandonedKey(ctx context.Context, kid domain.KeyID) {
	_, err := k.writer.Retire(ctx, kid)
	switch {
	case err == nil:
		k.retired.Add(1)
	case errors.Is(err, iamerr.ErrFailedPrecondition):
		k.logger.Warn("signing key generated for a hand-over that reported a failure is no longer published — "+
			"the hand-over may have landed", "kid", string(kid), "err", err.Error())
	default:
		k.failures.Add(1)
		k.logger.Warn("signing key generated for a hand-over that did not happen could not be retired — "+
			"the sweeper retires it once it is older than stranded_after",
			"kid", string(kid), "stranded_after", k.cfg.StrandedAfter.String(), "err", err.Error())
	}
}

// LifecycleOutcome — исход действия оператора над ключом.
type LifecycleOutcome struct {
	// KID — ключ, над которым совершено действие.
	KID domain.KeyID
	// Replacement — ключ, к которому перешла подпись; пусто — подпись не
	// переходила.
	Replacement domain.KeyID
	// Signer — подписывающий, УСТАНОВЛЕННЫЙ ЧТЕНИЕМ после того, как замена,
	// заводимая этим вызовом, не легла. Кем он поставлен, вызов не знает:
	// соседней репликой на старте, вторым оператором с тем же повтором либо
	// записью самого вызова, чья фиксация отказала неоднозначно. Пусто — такого
	// чтения не было.
	Signer domain.KeyID
	// AlreadyDone — ключ уже был в целевом состоянии: повтор команды не отказ
	// и не второе действие.
	AlreadyDone bool
}

// requireDecider — действие оператора над ключом не бывает анонимным: событие
// называет ключ И того, кто решение принял.
func requireDecider(verb, decidedBy string) error {
	if strings.TrimSpace(decidedBy) == "" {
		return fmt.Errorf("signingkeys: %s requires naming who decided it", verb)
	}
	return nil
}

// Retire выводит ключ из обращения: он перестаёт подписывать и остаётся в
// наборе всю отсрочку, чтобы подписанные им токены дожили свой срок.
//
// Вывод ПОДПИСЫВАЮЩЕГО ключа — это передача подписи новому, а не снятие: служба
// без подписывающего не выдаёт ни одного токена, и «вывели ключ» не должно
// значить «остановили выдачу». Передача условна на то, что ключ всё ещё
// подписывает; проигравшая передача перечитывает состояние и отвечает по нему.
func (k *Keystore) Retire(ctx context.Context, kid domain.KeyID, decidedBy string) (LifecycleOutcome, error) {
	out := LifecycleOutcome{KID: kid}
	if err := requireDecider("retiring a signing key", decidedBy); err != nil {
		return out, err
	}
	rec, err := k.reader.Get(ctx, kid)
	if err != nil {
		return out, err
	}
	switch rec.State {
	case domain.SigningKeyActive:
		pub, rerr := k.rotateReplacing(ctx, kid, 0, k.abandon)
		if errors.Is(rerr, ErrSignerChanged) {
			// Подписывающего сменили раньше нас: ответ — по тому, что стало.
			return k.retireOutcomeAfterRace(ctx, kid)
		}
		if rerr != nil {
			return out, rerr
		}
		out.Replacement = pub.KID
	case domain.SigningKeyPublished:
		retiredAt, werr := k.writer.Retire(ctx, kid)
		if werr != nil {
			k.failures.Add(1)
			return out, werr
		}
		k.retired.Add(1)
		k.logger.Info("published signing key retired", "kid", string(kid), "decided_by", decidedBy,
			"retired_at", retiredAt.UTC().Format(time.RFC3339))
		return out, nil
	case domain.SigningKeyRetired:
		out.AlreadyDone = true
		return out, nil
	default:
		return out, fmt.Errorf("%w: signing key %s is %s — it is out of the key set and cannot be retired",
			iamerr.ErrFailedPrecondition, kid, rec.State)
	}
	k.logger.Info("signing key retired from signing", "kid", string(kid), "decided_by", decidedBy,
		"replacement_kid", string(out.Replacement))
	return out, nil
}

// retireOutcomeAfterRace отвечает по состоянию ключа после чужой передачи
// подписи: выведенный ключ — уже сделано, иной — невыполненное предусловие.
func (k *Keystore) retireOutcomeAfterRace(ctx context.Context, kid domain.KeyID) (LifecycleOutcome, error) {
	out := LifecycleOutcome{KID: kid}
	rec, err := k.reader.Get(ctx, kid)
	if err != nil {
		return out, err
	}
	if rec.State != domain.SigningKeyRetired {
		return out, fmt.Errorf("%w: signing key %s is %s after a concurrent hand-over",
			iamerr.ErrFailedPrecondition, kid, rec.State)
	}
	out.AlreadyDone = true
	return out, nil
}

// Compromise объявляет ключ утёкшим: он покидает набор немедленно, и
// подписанные им токены отвергаются. Это принятая цена, а не дефект.
//
// # Порядок: снять, потом заменить — и почему не наоборот
//
// Замена первой оставила бы утёкший ключ в наборе на время порождения нового,
// и всё это время токен, подписанный утёкшим материалом, проходил бы проверку.
// Снятие первым даёт обратное окно — служба какое-то время не подписывает, — и
// оно выбрано: отказ в выдаче виден сразу и чинится повтором, принятая подделка
// не видна никогда.
//
// # Частичный исход
//
// Снятие удалось, замена — нет: снятие НЕ откатывается (утёкший ключ в набор не
// возвращается ни при каком отказе), вызывающий получает
// ErrNoSignerAfterCompromise, а повтор той же команды отвечает AlreadyDone,
// довершает замену и называет её в Replacement. Замена заводится, только когда
// подписывающего нет: утечка не подписывающего ключа подпись не трогает.
//
// «Подписывающего нет» судится ЧТЕНИЕМ, а не отказом чтения и не отказом
// записи: сбой хранилища на чтении и вызов, кончившийся посреди замены, дают
// ErrSignerUnknownAfterCompromise — о подписи вердикта нет, и называть службу
// неподписывающей нечем. Не легшая замена при живом вызове сама ничего о подписи
// не говорит, поэтому подписывающий ПЕРЕЧИТЫВАЕТСЯ после неё: прочитан —
// исход без отказа и с подписывающим в Signer; прочитано, что его нет, —
// ErrNoSignerAfterCompromise; чтение отказало — ErrSignerUnknownAfterCompromise.
func (k *Keystore) Compromise(ctx context.Context, kid domain.KeyID, decidedBy string) (LifecycleOutcome, error) {
	out := LifecycleOutcome{KID: kid}
	if err := requireDecider("declaring a key compromised", decidedBy); err != nil {
		return out, err
	}
	if err := k.writer.Compromise(ctx, kid); err != nil {
		if !errors.Is(err, iamerr.ErrFailedPrecondition) {
			k.failures.Add(1)
			return out, err
		}
		// Ноль строк условного перехода: ключа нет ЛИБО он уже снят. Различает
		// их чтение — ошибившийся в идентификаторе обязан об этом узнать.
		rec, gerr := k.reader.Get(ctx, kid)
		if gerr != nil {
			return out, gerr
		}
		if rec.State != domain.SigningKeyCompromised {
			return out, err
		}
		out.AlreadyDone = true
	} else {
		k.compromised.Add(1)
		k.logger.Warn("signing key declared compromised — it leaves the key set immediately",
			"kid", string(kid), "decided_by", decidedBy)
	}

	_, aerr := k.reader.Active(ctx)
	switch {
	case aerr == nil:
		return out, nil
	case !errors.Is(aerr, iamerr.ErrFailedPrecondition):
		k.failures.Add(1)
		return out, fmt.Errorf("%w: reading the signing key: %w", ErrSignerUnknownAfterCompromise, aerr)
	}
	pub, rerr := k.Rotate(ctx)
	if rerr != nil {
		if ctx.Err() != nil {
			// Вызов кончился посреди замены: запись её могла и лечь. Исход
			// замены не установлен, и «замены нет» было бы утверждением
			// без основания.
			return out, fmt.Errorf("%w: the call ended during the replacement: %w", ErrSignerUnknownAfterCompromise, rerr)
		}
		return k.compromiseOutcomeAfterFailedReplacement(ctx, out, decidedBy, rerr)
	}
	out.Replacement = pub.KID
	k.logger.Warn("signing handed over after a compromise", "compromised_kid", string(kid),
		"kid", string(pub.KID), "decided_by", decidedBy)
	return out, nil
}

// compromiseOutcomeAfterFailedReplacement выбирает исход утечки, когда замена,
// заводимая этим вызовом, не легла, — по подписывающему, ПЕРЕЧИТАННОМУ после
// отказа, а не по чтению, сделанному до него.
//
// Отказ замены о подписи не говорит ничего: повышение отказывает и тогда, когда
// подписывающим успел стать чужой ключ (реплика обеспечила подписывающего на
// старте, второй оператор гнал тот же повтор), и тогда, когда фиксация
// отказала неоднозначно. Исходов три, и у каждого своё основание: подписывающий
// прочитан — отказа нет, он назван; прочитано, что его нет, — частичный исход;
// чтение отказало — о подписи вердикта нет.
func (k *Keystore) compromiseOutcomeAfterFailedReplacement(
	ctx context.Context,
	out LifecycleOutcome,
	decidedBy string,
	replaceErr error,
) (LifecycleOutcome, error) {
	rec, aerr := k.reader.Active(ctx)
	switch {
	case aerr == nil:
		out.Signer = rec.KID
		k.logger.Warn("the replacement after a compromise failed, and the signing key read after the failure signs",
			"compromised_kid", string(out.KID), "kid", string(rec.KID), "decided_by", decidedBy,
			"replacement_err", replaceErr.Error())
		return out, nil
	case errors.Is(aerr, iamerr.ErrFailedPrecondition):
		return out, fmt.Errorf("%w: %w", ErrNoSignerAfterCompromise, replaceErr)
	default:
		k.failures.Add(1)
		return out, fmt.Errorf("%w: reading the signing key after the failed replacement: %w (replacement: %w)",
			ErrSignerUnknownAfterCompromise, aerr, replaceErr)
	}
}

// RotateIfDue передаёт подпись новому ключу, когда до объявленного срока
// подписывающего осталось не больше запаса ротации.
//
// # Решение: срок управляет РОТАЦИЕЙ, а не отбором подписывающего (#314)
//
// Объявленный срок ключа (`NotAfter`) можно было бы судить на отборе —
// отказываться подписывать ключом с истёкшим сроком. Выбрано другое: ротатор
// зовётся ДО срока. Отбор, отвергающий истёкший ключ, превращал бы любой
// пропуск ротации в остановку выдачи — отказ по календарю, а не по событию;
// ротация до срока держит выдачу и делает срок действующим. Запас ротации
// объявлен вызывающим с расчётом на пропущенные проходы.
//
// При отказе передачи используется самостоятельный срок вывода кандидата.
func (k *Keystore) RotateIfDue(ctx context.Context) (bool, error) {
	return k.rotateIfDue(ctx, k.abandon)
}

// RotateIfDueWithinDeadline обслуживает фоновый раунд. Попытка вывести ключ
// входит в его бюджет. Следующий проход обработает оставшийся PUBLISHED.
func (k *Keystore) RotateIfDueWithinDeadline(ctx context.Context) (bool, error) {
	return k.rotateIfDue(ctx, k.abandonWithinDeadline)
}

func (k *Keystore) rotateIfDue(ctx context.Context, abandon func(context.Context, domain.KeyID)) (bool, error) {
	kid, err := k.reader.RotationCandidate(ctx, k.cfg.RotationLead)
	if err != nil {
		k.failures.Add(1)
		return false, fmt.Errorf("signingkeys: read the signing key: %w", err)
	}
	if kid == "" {
		return false, nil
	}
	if _, err := k.rotateReplacing(ctx, kid, k.cfg.RotationLead, abandon); err != nil {
		if errors.Is(err, ErrSignerChanged) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// ObserveRetirements фиксирует, когда вывод стал видимым соседней транзакции.
func (k *Keystore) ObserveRetirements(ctx context.Context) error {
	if err := k.writer.ObserveRetirements(ctx); err != nil {
		k.failures.Add(1)
		return err
	}
	return nil
}

// SweepRemovable — сметатель ключей без будущего. Возвращает число СНЯТЫХ.
//
// Выведенный ключ, чья отсрочка истекла, снимается из набора. Отсрочка
// ВЫЧИСЛЕНА и передана настройкой; здесь она только применяется: ключ
// снимается не «когда решили», а когда истёк последний подписанный им токен
// плюс потолок кэша самого медленного потребителя.
//
// Опубликованный ключ старше StrandedAfter ВЫВОДИТСЯ — это передача, которую
// никто не довёл. Хранилище отбирает ограниченную партию по своим часам,
// пропускает занятые строки и проверяет пригодность перехода под блокировкой.
// Выведенный здесь снимается через отсрочку, как всякий выведенный.
func (k *Keystore) SweepRemovable(ctx context.Context) (int, error) {
	changes, err := k.writer.Sweep(ctx, k.cfg.StrandedAfter, k.cfg.RemovalGrace)
	if err != nil {
		k.failures.Add(1)
		return 0, err
	}
	var n int
	for _, change := range changes {
		switch change.State {
		case domain.SigningKeyRetired:
			k.retired.Add(1)
			k.logger.Warn("signing key stranded before its hand-over retired by the sweeper",
				"kid", string(change.KID), "created_at", change.CreatedAt.UTC().Format(time.RFC3339),
				"stranded_after", k.cfg.StrandedAfter.String(),
				"retired_at", change.RetiredAt.UTC().Format(time.RFC3339))
		case domain.SigningKeyRemoved:
			k.removed.Add(1)
			n++
			k.logger.Info("signing key removed from the key set", "kid", string(change.KID))
		}
	}
	k.sweeps.Add(1)
	return n, nil
}

// EnsureSigningKey обеспечивает наличие подписывающего ключа при старте.
//
// Идемпотентна: при уже существующем подписывающем не делает ничего. Отказ
// хранилища НЕ подменяется порождением — иначе недоступная база на старте
// давала бы новый ключ на каждой реплике.
//
// ПОРЯДОК ЗДЕСЬ НЕСУЩИЙ, а не оформление (задача kacho#1062): ключница читается
// ПЕРВОЙ, и предъявленный ключ обёртки обязан открыть уже записанное — прежде
// чем что бы то ни было порождается. Обратный порядок давал класс, в котором
// «пересоздали стенд» и «потеряли все подписи» неотличимы: приватная половина
// перестаёт разворачиваться, подписывающего «нет», ключница молча заводит
// новый, служба поднимается, набор отвечает — а каждый ранее выданный токен
// уже непроверяем, и ни одного сообщения о потере нет.
func (k *Keystore) EnsureSigningKey(ctx context.Context) error {
	// Недоступное хранилище — НЕ «ключница пуста»: порождение здесь дало бы
	// новый ключ на каждой реплике при первом же сбое сети.
	if err := k.VerifyWrappingKey(ctx); err != nil {
		return err
	}

	rec, aerr := k.reader.Active(ctx)
	if aerr == nil {
		k.logger.Info("signing key already present", "kid", string(rec.KID))
		return nil
	}
	if !errors.Is(aerr, iamerr.ErrFailedPrecondition) {
		k.failures.Add(1)
		return fmt.Errorf("signingkeys: read the signing key: %w", aerr)
	}
	pub, gerr := k.Rotate(ctx)
	if gerr != nil {
		return fmt.Errorf("signingkeys: no signing key and none could be created: %w", gerr)
	}
	k.logger.Info("signing key bootstrapped", "kid", string(pub.KID))
	return nil
}

// VerifyWrappingKey доказывает, что предъявленный ключ обёртки открывает уже
// записанное, и НИЧЕГО не меняет.
//
// Отдельно от EnsureSigningKey, потому что нужен и тому, кто подписывающего
// заводить НЕ вправе: действие оператора над ключом (#314) может породить
// замену, и порождённая с чужим ключом обёртки она была бы нечитаема каждой
// репликой, — а лечить подпись до глагола оно не должно, иначе глагол не видит
// того, что сделал, и отказ по ключу меняет набор.
func (k *Keystore) VerifyWrappingKey(ctx context.Context) error {
	set, err := k.reader.KeySet(ctx)
	if err != nil {
		k.failures.Add(1)
		return fmt.Errorf("signingkeys: read the key set: %w", err)
	}
	if err := k.assertWrappingKeyOpens(set); err != nil {
		return err
	}
	// Величина печатается ВСЕГДА, включая ноль: «ключ обёртки проверен на нуле
	// ключей» обязано быть отличимо от «проверка не исполнялась».
	k.logger.Info("wrapping key opens the stored key set", "keys_in_set", len(set))
	return nil
}

// assertWrappingKeyOpens доказывает, что предъявленный ключ обёртки
// разворачивает КАЖДЫЙ ключ набора.
//
// Почему весь набор, а не один подписывающий: опубликованный ключ вступает в
// подпись позже, и отложенный отказ пришёлся бы на ротацию — то есть на момент,
// который выбирает платформа, а не оператор. Выведенный ключ остаётся в наборе
// на отсрочку, и его нечитаемость есть тот же признак смены ключа обёртки.
// Снятые и объявленные утёкшими в набор не входят и здесь не рассматриваются:
// их приватная половина не нужна никогда, и требовать её читаемости значило бы
// сделать отказ невылечимым.
//
// Отказ называет ВСЕ нечитаемые ключи и их долю: одно имя из десяти читается
// как единичная поломка, тогда как предмет — смена ключа обёртки целиком.
func (k *Keystore) assertWrappingKeyOpens(set []domain.SigningKeyRecord) error {
	var unreadable []string
	for _, rec := range set {
		if _, err := k.wrapper.Unwrap(rec.PrivateKeyWrapped); err != nil {
			unreadable = append(unreadable, string(rec.KID))
		}
	}
	if len(unreadable) == 0 {
		return nil
	}
	k.failures.Add(1)
	// Текст отказа — рантайм-диагностика оператору, поднимающему стенд: он
	// обязан назвать предмет прямо. Материала здесь нет и быть не может —
	// названы только идентификаторы ключей, публикуемые в наборе.
	return fmt.Errorf(
		"%w: %d of %d keys in the key set do not open (%s); the store outlived the wrapping key that wrapped them. "+
			"Restore that wrapping key — a different one cannot be substituted, and generating a fresh signing key over "+
			"unreadable ones would void every token already issued without saying so",
		ErrWrappingKeyMismatch, len(unreadable), len(set), strings.Join(unreadable, ", "))
}

// PublishedSet возвращает набор в ПУБЛИКУЕМОЙ форме.
//
// Проекция строк ключницы; собственной копии набора публикатор не держит,
// поэтому состояния «ключ подписывает, а в ответе его нет» не существует.
func (k *Keystore) PublishedSet(ctx context.Context) ([]domain.PublishedKey, error) {
	return k.reader.PublishedSet(ctx)
}

// ActiveSigningKey отдаёт материал вызывающим с отдельно поданными часами.
func (k *Keystore) ActiveSigningKey(ctx context.Context) (tokensigner.SigningMaterial, error) {
	snapshot, err := k.ActiveSigningSnapshot(ctx)
	return snapshot.Material, err
}

// ActiveSigningSnapshot читает тот же снимок ключа и момента для `iat`.
// Приватная половина разворачивается в процессе подписанта.
func (k *Keystore) ActiveSigningSnapshot(ctx context.Context) (tokensigner.SigningSnapshot, error) {
	rec, at, err := k.reader.ActiveSnapshot(ctx)
	if err != nil {
		k.failures.Add(1)
		return tokensigner.SigningSnapshot{}, err
	}
	plain, err := k.wrapper.Unwrap(rec.PrivateKeyWrapped)
	if err != nil {
		k.failures.Add(1)
		// Текст не несёт ни байта материала и не называет, чем именно
		// значение негодно.
		return tokensigner.SigningSnapshot{}, fmt.Errorf("signingkeys: signing key %s is not readable back: %w", rec.KID, err)
	}
	return tokensigner.SigningSnapshot{
		Material: tokensigner.SigningMaterial{
			KID:           rec.KID,
			Algorithm:     rec.Algorithm,
			PrivateKeyPEM: plain,
			PublicKeyPEM:  rec.PublicKeyPEM,
		},
		TakenAt: at,
	}, nil
}

// CheckSigningKey предъявляет выбранный ключ перед возвратом подписанного JWT.
func (k *Keystore) CheckSigningKey(ctx context.Context, kid domain.KeyID) error {
	if err := k.reader.CheckSigningKey(ctx, kid); err != nil {
		k.failures.Add(1)
		return err
	}
	return nil
}

var _ tokensigner.KeyProvider = (*Keystore)(nil)
var _ tokensigner.KeySnapshotProvider = (*Keystore)(nil)

// newKeyID порождает идентификатор ключа объявленной формы.
//
// Значение уникально by construction (80 бит из системного источника
// случайности), поэтому «попарно различны» верно БЕЗ проверки-перед-вставкой:
// та была бы software check-then-act, запрещённый ban #10, и под конкуренцией
// два порождения увидели бы один и тот же свободный идентификатор.
//
// Пространство идентификаторов ресурсов (pkg/ids) здесь намеренно НЕ
// используется: `kid` ресурсом не является, и его появление в маршрутизаторе
// префиксов означало бы, что чужой идентификатор ключа выглядит нашим
// ресурсом.
func newKeyID() (domain.KeyID, error) {
	var raw [10]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("signingkeys: key id entropy: %w", err)
	}
	kid := domain.KeyID("kaname-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])))
	if err := kid.Validate(); err != nil {
		return "", fmt.Errorf("signingkeys: generated key id: %w", err)
	}
	return kid, nil
}
