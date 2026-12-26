// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package humansession

// observer.go — порт наблюдаемости полосы (Р14, Ф3-48). Клетки заводятся нулём
// до первого события (форма Ф-е) — перечни исходов закрыты и отдаются
// приёмнику словарями ниже; приёмник ими и засевает клетки.

import (
	"errors"

	"github.com/PRO-Robotech/kaname/internal/assurance"
)

// LoginOutcome — исход входа по причине. Перечень закрыт: исходы проверяющего
// — из его словаря (`passwordverify.OutcomeNames`), плюс исходы полосы.
type LoginOutcome string

const (
	LoginOutcomeIssued        LoginOutcome = "issued"
	LoginOutcomeNoRow         LoginOutcome = "no-row"         // адреса нет
	LoginOutcomeBlocked       LoginOutcome = "blocked"        // личность заблокирована
	LoginOutcomeRateLimited   LoginOutcome = "rate-limited"   // отказ по частоте
	LoginOutcomeStoreFailed   LoginOutcome = "store-failed"   // хранилище не ответило
	LoginOutcomeVerifierIssue LoginOutcome = "verifier-issue" // наш отказ проверяющего: формат, тело, потолок
	LoginOutcomeMismatched    LoginOutcome = "mismatched"
	LoginOutcomeMaterialNone  LoginOutcome = "material-missing"
	LoginOutcomeCapacity      LoginOutcome = "capacity-exhausted"
	// LoginOutcomeSecondFactorRefused — пароль сошёлся, вход отказан по полю
	// `secondFactor` (Ф12): какой именно исход — в клетках предъявления.
	LoginOutcomeSecondFactorRefused LoginOutcome = "second-factor-refused"
	// LoginOutcomeSecondFactorNotEnrolled — пароль сошёлся, код предъявлен, а
	// фактора у личности нет (строки нет либо `pending`). Наружу — тот же один
	// отказ входа и та же попытка, что «код не тот» (Ф12-13 «е», Р7 редакции 8,
	// kaname#257): иначе код ответа называл бы совпавший пароль всякому, кто
	// приложил код. Различимость — только этой клеткой и журналом; клетка
	// отказов второго фактора `not-enrolled` считает отказы ПОД СЕССИЕЙ и на
	// входе не растёт.
	LoginOutcomeSecondFactorNotEnrolled LoginOutcome = "second-factor-not-enrolled"
	// LoginOutcomeBeforeCutoff — пароль сошёлся, а момент входа не позже
	// стоящей отсечки личности (принудительный выход, завершение
	// восстановления, сброс второго фактора администратором облака): вход накрыт ею, и
	// сессии не выдаёт (kaname#385, Р1, Р3). Наружу — тот же один отказ, что на
	// неверный пароль, попыткой не считается: удостоверение предъявлено верно,
	// и принудительный выход иначе приближал бы человека к отказу по частоте.
	LoginOutcomeBeforeCutoff LoginOutcome = "before-cutoff"
)

// LoginOutcomes — закрытый перечень исходов входа.
func LoginOutcomes() []LoginOutcome {
	return []LoginOutcome{
		LoginOutcomeIssued, LoginOutcomeNoRow, LoginOutcomeBlocked, LoginOutcomeRateLimited,
		LoginOutcomeStoreFailed, LoginOutcomeVerifierIssue, LoginOutcomeMismatched,
		LoginOutcomeMaterialNone, LoginOutcomeCapacity, LoginOutcomeSecondFactorRefused,
		LoginOutcomeSecondFactorNotEnrolled, LoginOutcomeBeforeCutoff,
	}
}

// AccessKeyLoginOutcome — исход полосы входа КЛЮЧОМ (Ф13 Р10, Ф13-30).
// Наружу все отказы уходят одним ответом (Р7); причина различима только этой
// клеткой и журналом службы.
//
// Перечень клеток единого отказа — ровно тот, что объявлен приёмкой (Ф13-30):
// подпись · удостоверение неизвестно · происхождение · хэш имени · присутствие
// · счётчик · испытание · рукоятка · блокировка. У каждой есть исход, который
// её увеличивает; клетки «ключ снят» НЕТ — снятие удаляет строку, и у
// проверяющего это то же состояние, что «удостоверения не было» (Р15).
// Отказы проверяющего, у которых своей клетки нет (негодная форма данных
// утверждения, тип клиентских данных, алгоритм вне перечня), считает клетка
// «подпись»: утверждение не сверено открытым ключом строки — это и есть её
// предмет. Проигравший конкуренции за сдвиг счётчика — клетка «счётчик».
type AccessKeyLoginOutcome string

const (
	AccessKeyLoginIssued          AccessKeyLoginOutcome = "issued"
	AccessKeyLoginChallengeIssued AccessKeyLoginOutcome = "challenge-issued"
	AccessKeyLoginSignature       AccessKeyLoginOutcome = "signature"
	// имя клетки счётчика отказов («удостоверение неизвестно»),
	// а не секрет: значение уходит в метку счётчика, ответ предъявителю у всех
	// клеток единого отказа один.
	accessKeyLoginUnknown AccessKeyLoginOutcome = "credential-unknown"
	// AccessKeyLoginCredentialUnknown сохраняет исходное имя константы для вызывающих.
	AccessKeyLoginCredentialUnknown                       = accessKeyLoginUnknown
	AccessKeyLoginOrigin            AccessKeyLoginOutcome = "origin"
	AccessKeyLoginRPIDHash          AccessKeyLoginOutcome = "rp-id-hash"
	AccessKeyLoginPresence          AccessKeyLoginOutcome = "presence"
	AccessKeyLoginCounter           AccessKeyLoginOutcome = "counter"
	AccessKeyLoginChallenge         AccessKeyLoginOutcome = "challenge"
	AccessKeyLoginUserHandle        AccessKeyLoginOutcome = "user-handle"
	AccessKeyLoginBlocked           AccessKeyLoginOutcome = "blocked"
	AccessKeyLoginRateLimited       AccessKeyLoginOutcome = "rate-limited"
	AccessKeyLoginStoreFailed       AccessKeyLoginOutcome = "store-failed"
)

// AccessKeyLoginOutcomes — закрытый перечень: приёмник засевает им клетки
// нулём до первого события (Ф3 Р14).
func AccessKeyLoginOutcomes() []AccessKeyLoginOutcome {
	return []AccessKeyLoginOutcome{
		AccessKeyLoginIssued, AccessKeyLoginChallengeIssued,
		AccessKeyLoginSignature, AccessKeyLoginCredentialUnknown, AccessKeyLoginOrigin, AccessKeyLoginRPIDHash,
		AccessKeyLoginPresence, AccessKeyLoginCounter, AccessKeyLoginChallenge, AccessKeyLoginUserHandle,
		AccessKeyLoginBlocked, AccessKeyLoginRateLimited, AccessKeyLoginStoreFailed,
	}
}

// StepUpAccessKeyOutcomes — клетки ветви ключа церемонии повышения
// (kaname#827, Р10): подмножество словаря полосы входа ключом, которое ветвь
// ПРОИЗВОДИТ. «Выдана сессия» и «блокировка» здесь не растут: сессия уже
// разрешена, и сессии ветвь не выдаёт; принятое предъявление считает клетка
// `webauthn × matched` предъявлений второго фактора.
func StepUpAccessKeyOutcomes() []AccessKeyLoginOutcome {
	return []AccessKeyLoginOutcome{
		AccessKeyLoginChallengeIssued,
		AccessKeyLoginSignature, AccessKeyLoginCredentialUnknown, AccessKeyLoginOrigin, AccessKeyLoginRPIDHash,
		AccessKeyLoginPresence, AccessKeyLoginCounter, AccessKeyLoginChallenge, AccessKeyLoginUserHandle,
		AccessKeyLoginStoreFailed,
	}
}

// RewriteOutcome — исход переписывания материала при успешной проверке
// (Ф3-43; ID-PW-1 PWV-08…11, 19): переписано · не требовалось · отказ записи ·
// не переписывается по причине (72 байта · нулевой байт).
type RewriteOutcome string

const (
	RewriteDone               RewriteOutcome = "rewritten"
	RewriteNotNeeded          RewriteOutcome = "not-needed"
	RewriteWriteFailed        RewriteOutcome = "write-failed"
	RewriteSkippedLong72      RewriteOutcome = "skipped-72-bytes"
	RewriteSkippedNulByte     RewriteOutcome = "skipped-nul-byte"
	RewriteSkippedStale       RewriteOutcome = "skipped-stale-material"
	RewriteSkippedUnjudgeable RewriteOutcome = "skipped-unjudgeable"
)

// RewriteOutcomes — закрытый перечень.
func RewriteOutcomes() []RewriteOutcome {
	return []RewriteOutcome{RewriteDone, RewriteNotNeeded, RewriteWriteFailed,
		RewriteSkippedLong72, RewriteSkippedNulByte, RewriteSkippedStale, RewriteSkippedUnjudgeable}
}

// BreachCheckOutcome — исход проверки по базе утечек (Р11, Ф3-34).
type BreachCheckOutcome string

const (
	BreachCheckClean         BreachCheckOutcome = "clean"
	BreachCheckFound         BreachCheckOutcome = "found"
	BreachCheckUnavailable   BreachCheckOutcome = "unavailable"   // проход громко
	BreachCheckMisconfigured BreachCheckOutcome = "misconfigured" // отказ
	BreachCheckDisabled      BreachCheckOutcome = "disabled"
)

// BreachCheckOutcomes — закрытый перечень.
func BreachCheckOutcomes() []BreachCheckOutcome {
	return []BreachCheckOutcome{BreachCheckClean, BreachCheckFound, BreachCheckUnavailable, BreachCheckMisconfigured, BreachCheckDisabled}
}

// FormRefusal — отказы формы (Ф3-36): признака нет · признак не подошёл.
type FormRefusal string

const (
	FormRefusalMissing  FormRefusal = "missing"
	FormRefusalRejected FormRefusal = "rejected"
)

// FormRefusals — закрытый перечень.
func FormRefusals() []FormRefusal { return []FormRefusal{FormRefusalMissing, FormRefusalRejected} }

// RecoveryRequestOutcome — исход запроса кода восстановления (Ф5-01, Ф5-02).
// Вызывающий видит ОДИН ответ; причина — только здесь.
type RecoveryRequestOutcome string

const (
	RecoveryRequestQueued      RecoveryRequestOutcome = "queued"       // код выдан, письмо в очереди
	RecoveryRequestNoRow       RecoveryRequestOutcome = "no-row"       // адреса нет ни у кого
	RecoveryRequestUnverified  RecoveryRequestOutcome = "unverified"   // адрес не подтверждён, и строка — `BLOCKED` либо приглашение без пароля (kaname#458, Р2)
	RecoveryRequestStoreFailed RecoveryRequestOutcome = "store-failed" // хранилище не ответило
	// Пределы запроса (kaname#456): окно обращений источника полно · окно писем
	// адресата полно · работа вне пути ответа не принята — предел одновременных
	// работ исчерпан. Ответ вызывающему у всех трёх тот же.
	RecoveryRequestSourcePaced     RecoveryRequestOutcome = "source-paced"
	RecoveryRequestRecipientPaced  RecoveryRequestOutcome = "recipient-paced"
	RecoveryRequestDispatchDropped RecoveryRequestOutcome = "dispatch-dropped"
	RecoveryRequestExpired         RecoveryRequestOutcome = "dispatch-expired"
)

// RecoveryRequestOutcomes — закрытый перечень.
func RecoveryRequestOutcomes() []RecoveryRequestOutcome {
	return []RecoveryRequestOutcome{RecoveryRequestQueued, RecoveryRequestNoRow, RecoveryRequestUnverified, RecoveryRequestStoreFailed,
		RecoveryRequestSourcePaced, RecoveryRequestRecipientPaced, RecoveryRequestDispatchDropped, RecoveryRequestExpired}
}

// RecoveryCompletionOutcome — исход предъявления кода (Ф5-03…08, Ф5-17).
type RecoveryCompletionOutcome string

const (
	RecoveryCompletionIssued           RecoveryCompletionOutcome = "issued"            // сессия выдана
	RecoveryCompletionNoRow            RecoveryCompletionOutcome = "no-row"            // адреса нет ни у кого
	RecoveryCompletionCodeRejected     RecoveryCompletionOutcome = "code-rejected"     // код неверен, истёк либо применён
	RecoveryCompletionBlocked          RecoveryCompletionOutcome = "blocked"           // личность заблокирована (Ф1-59)
	RecoveryCompletionRateLimited      RecoveryCompletionOutcome = "rate-limited"      // отказ по частоте
	RecoveryCompletionPasswordRejected RecoveryCompletionOutcome = "password-rejected" // новый пароль негоден по правилу
	RecoveryCompletionStoreFailed      RecoveryCompletionOutcome = "store-failed"      // хранилище не ответило
	// Неподтверждённая запись с паролем (kaname#458, Р3 п. 7): переход записи
	// без удостоверений к владельцу ящика, сессия выдана · восстановление
	// записи с удостоверениями (отметка поставлена, удостоверения на месте),
	// сессия выдана · приглашение под строкой `PENDING` негодно — исход
	// откатан, код годен (Р6).
	RecoveryCompletionAddressClaimed  RecoveryCompletionOutcome = "address-claimed"
	RecoveryCompletionAddressVerified RecoveryCompletionOutcome = "address-verified"
	RecoveryCompletionInviteNotValid  RecoveryCompletionOutcome = "invite-not-valid"
)

// RecoveryCompletionOutcomes — закрытый перечень.
func RecoveryCompletionOutcomes() []RecoveryCompletionOutcome {
	return []RecoveryCompletionOutcome{
		RecoveryCompletionIssued, RecoveryCompletionNoRow, RecoveryCompletionCodeRejected, RecoveryCompletionBlocked,
		RecoveryCompletionRateLimited, RecoveryCompletionPasswordRejected, RecoveryCompletionStoreFailed,
		RecoveryCompletionAddressClaimed, RecoveryCompletionAddressVerified, RecoveryCompletionInviteNotValid,
	}
}

// StoreFailureVerb — глагол своих данных под живой сессией, которому хранилище
// не ответило (kaname#691). Наружу такой отказ один — `UNAVAILABLE` без
// причины; без клетки оператор узнавал о нём от людей, а не от тревоги.
//
// Перечень закрыт и называет ГЛАГОЛЫ, а не шаги внутри них: клетку ставит
// единственная точка на выходе глагола ([observeStoreFailure]), и новый
// возврат `ErrStoreUnavailable` в его теле считается без отдельной правки.
// Помощники, общие со входом (сверка кода, разрешение сессии), клетку не
// ставят: вход пишет свой исход `store-failed`, и один сбой не считается
// дважды под разными именами.
type StoreFailureVerb string

const (
	StoreFailureStepUp                StoreFailureVerb = "step-up"
	StoreFailureSecondFactorEnroll    StoreFailureVerb = "second-factor-enroll"
	StoreFailureSecondFactorConfirm   StoreFailureVerb = "second-factor-confirm"
	StoreFailureSecondFactorStatus    StoreFailureVerb = "second-factor-status"
	StoreFailureSecondFactorRemove    StoreFailureVerb = "second-factor-remove"
	StoreFailureBackupCodesRegenerate StoreFailureVerb = "backup-codes-regenerate"
	StoreFailurePasswordChange        StoreFailureVerb = "password-change"
	StoreFailurePasswordEnroll        StoreFailureVerb = "password-enroll"
	// Свои сессии (kaname#735): перечень, выход из выбранной и выход из всех,
	// кроме текущей. Прежде их сбой хранилища не считал ни один ряд.
	StoreFailureOwnSessionsList      StoreFailureVerb = "own-sessions-list"
	StoreFailureOwnSessionEnd        StoreFailureVerb = "own-session-end"
	StoreFailureOwnSessionsEndOthers StoreFailureVerb = "own-sessions-end-others"
)

// StoreFailureVerbs — закрытый перечень: приёмник засевает им клетки нулём до
// первого события (Ф3 Р14).
func StoreFailureVerbs() []StoreFailureVerb {
	return []StoreFailureVerb{
		StoreFailureStepUp, StoreFailureSecondFactorEnroll, StoreFailureSecondFactorConfirm,
		StoreFailureSecondFactorStatus, StoreFailureSecondFactorRemove, StoreFailureBackupCodesRegenerate,
		StoreFailurePasswordChange, StoreFailurePasswordEnroll,
		StoreFailureOwnSessionsList, StoreFailureOwnSessionEnd, StoreFailureOwnSessionsEndOthers,
	}
}

// observeStoreFailure — классификатор на выходе глагола: сбой хранилища
// (`ErrStoreUnavailable`, в том числе обёрнутый) растит клетку глагола, всякий
// иной исход — нет. Ошибку возвращает как есть: наблюдение исхода не меняет.
func observeStoreFailure(o Observer, verb StoreFailureVerb, err error) error {
	if errors.Is(err, ErrStoreUnavailable) {
		o.StoreFailureObserved(verb)
	}
	return err
}

// Observer — приёмник событий полосы. Все методы обязаны быть дёшевы и не
// возвращать ничего: наблюдение не меняет исхода.
type Observer interface {
	LoginObserved(outcome LoginOutcome)
	NoSessionObserved(reason NoSessionReason)
	FormRefusalObserved(refusal FormRefusal)
	RateLimitObserved(scope FailureScope)
	// SourceUnknownObserved — вопрос о частоте задан БЕЗ адреса источника: ось
	// источника не спрашивалась. На живом проводе источник ставит край всегда
	// (Р10); ненулевой счёт означает, что до полосы дошёл запрос без него.
	SourceUnknownObserved()
	BreachCheckObserved(outcome BreachCheckOutcome)
	LogoutStoreFailureObserved()
	RewriteObserved(outcome RewriteOutcome)
	RecoveryRequestObserved(outcome RecoveryRequestOutcome)
	RecoveryCompletionObserved(outcome RecoveryCompletionOutcome)
	// Второй фактор (Ф12, Ф12-43): предъявления по способу × исходу, отказы
	// по состоянию/свежести/недоступности, события.
	SecondFactorPresentationObserved(method assurance.Method, outcome PresentationOutcome)
	SecondFactorRefusalObserved(refusal SecondFactorRefusal)
	SecondFactorEventObserved(event SecondFactorEvent)
	// AccessKeyLoginObserved — исход полосы входа ключом (Ф13 Р10): наружу
	// отказы неразличимы, поэтому причина живёт только здесь.
	AccessKeyLoginObserved(outcome AccessKeyLoginOutcome)
	// StoreFailureObserved — глагол своих данных отказал, потому что хранилище
	// не ответило (kaname#691).
	StoreFailureObserved(verb StoreFailureVerb)
	// StepUpAccessKeyObserved — исход ветви ключа церемонии повышения
	// (kaname#827, Р10): словарь клеток полосы входа ключом (`AccessKeyLoginOutcome`)
	// с меткой полосы повышения — второго словаря причин у ключа нет.
	StepUpAccessKeyObserved(outcome AccessKeyLoginOutcome)
	// SignCountRegressionObserved — сигнал клонирования (Ф7 Р6, kaname#827
	// Р10): утверждение ключа отвергнуто, потому что счётчик подписи не вырос
	// против прочитанного. Тот же сигнал, что у проверки утверждения Ф7; у
	// проигранного сдвига его нет.
	SignCountRegressionObserved()
}

// NopObserver — приёмник, ничего не считающий; для проб, не о наблюдаемости.
type NopObserver struct{}

func (NopObserver) LoginObserved(LoginOutcome)                                             {}
func (NopObserver) NoSessionObserved(NoSessionReason)                                      {}
func (NopObserver) FormRefusalObserved(FormRefusal)                                        {}
func (NopObserver) RateLimitObserved(FailureScope)                                         {}
func (NopObserver) SourceUnknownObserved()                                                 {}
func (NopObserver) BreachCheckObserved(BreachCheckOutcome)                                 {}
func (NopObserver) LogoutStoreFailureObserved()                                            {}
func (NopObserver) RewriteObserved(RewriteOutcome)                                         {}
func (NopObserver) RecoveryRequestObserved(RecoveryRequestOutcome)                         {}
func (NopObserver) RecoveryCompletionObserved(RecoveryCompletionOutcome)                   {}
func (NopObserver) SecondFactorPresentationObserved(assurance.Method, PresentationOutcome) {}
func (NopObserver) SecondFactorRefusalObserved(SecondFactorRefusal)                        {}
func (NopObserver) SecondFactorEventObserved(SecondFactorEvent)                            {}
func (NopObserver) AccessKeyLoginObserved(AccessKeyLoginOutcome)                           {}
func (NopObserver) StoreFailureObserved(StoreFailureVerb)                                  {}
func (NopObserver) StepUpAccessKeyObserved(AccessKeyLoginOutcome)                          {}
func (NopObserver) SignCountRegressionObserved()                                           {}
