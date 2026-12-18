<!--
Copyright (c) PRO-Robotech
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Проверки Kaname по kaname#925

Из 31 позиции 14 ранее получили сценарии Newman. Ниже разобраны остальные
17. В столбце уровня E означает публичный сценарий, I означает интеграционную
проверку с управляемыми данными или отказом, P означает проверку исходников
или конфигурации. Часть наблюдений принадлежит внешнему шлюзу. Они сохраняются
в приёмках, результаты его запуска здесь не заявлены.

| Позиция | Уровень | Что наблюдаем и где проверяем |
|---|---|---|
| AWI-09 | I + P | Внутренний вызов и доступный сосед проверяет `TestAWI09_IdentityUpsertIsNotServedOnTheInternalListener`. Отсутствие снятого метода в Kaname проверяет `TestAWI09_RetiredVerbLeavesNoTraceInTheTree`. Перепись внешнего дерева остаётся за его владельцем. |
| AWI-13 | I | `TestIntegration_AWI13_CensusFindsDeadEndsBeforeAndNoneAfter` сверяет данные PostgreSQL до и после миграции. |
| Ф3-04 | E + I | `IAM-LOGINLANE-OK-STORED-FORMAT-A` проверяет отказ и вход с тем же верным паролем. Изменение хранимого формата и повторный вход проверяют `TestLogin_F3_04_MigratedBcryptIsRewrittenAfterMatch` и `TestLogin_F3_43_RewriteOnlyTheCheckedMaterial`. |
| Ф3-06 | I + P | Атрибуты cookie проверяет `TestLane_F3_01_LoginIssuesTheSessionCookieAndANewFormContext`, конфигурацию проверяет `TestLoginLane_F3_28_33_41_EveryKnobRefusesByNameUnderOwn`. Сохранены доступные снаружи проверки cookie. |
| Ф3-13 | I | Для различения трёх ошибок вызываемых методов нужен шлюз с дублёром службы. Прогон относится к внешней системе. |
| Ф3-17 | I | Сбой хранилища при выходе, состояние сессии, аудит и повтор проверяют `TestLogout_F3_16_ThreeRecordsAreOneOutcome` и `TestLane_F3_15_18_LogoutEndsTheCarrierAndIsTheSameWithoutASession`. Поведение шлюза при этом отказе проверяется отдельно. |
| Ф3-25 | I | Момент отсечения обеих сессий, следующий вход и автор операции проверяют `TestUserTokenRevocations_F3_25_ForceLogoutMomentCutsBothSessionsAndSparesTheNext`, `TestIntegration_ForceLogoutEndsOurOwnLoginSession` и `TestForceLogout_AuditActorFromPrincipal_NotBody`. |
| Ф3-27 | I | `TestResolveHandler_F3_27_FiveCausesOneWireAnswer` сравнивает ответы внутреннего обработчика и причины в счётчиках. Комбинации причин внешнего шлюза остаются в его части сценария. |
| Ф3-34 | I | Ответы управляемого источника проверки паролей и решения при его недоступности или ошибочной настройке проверяют `TestBreachCheck_F3_34_ThreeOutcomesByType` и `TestPasswordRule_F3_34_UnavailableAuthorityPassesLoudlyMisconfiguredRefuses`. |
| Ф3-43 | I | Границы параметров и возраста проверяет `TestLogin_F3_43_TransferredCostAndAge`. Два одновременных входа и смену между проверкой и записью сверяет `TestLogin_F3_43_RewriteOnlyTheCheckedMaterial` через HTTP и PostgreSQL. |
| PWV-03 | I | `TestLogin_PWV03_RefusalPreservesEveryCostClass` сравнивает код и тело ответа, сессии и хранимые значения пяти классов. Все положительные входы выполняются последними. Время измеряется отдельно по Ф3-31. |
| Ф4-14 | I | `TestRegisterIntegration_F4_14_LiveOnPostgres` измеряет отказы на реальной базе после подготовки занятого адреса и исчерпанного ограничения. |
| Ф4-15 | I | `TestRegisterTiming_F4_14_15_Live` проверяет чувствительность к дополнительному вычислению. |
| Ф4-16 | I | `TestRegisterTiming_F4_14_16_CriterionOnSyntheticSamples` проверяет отказ от вывода при чрезмерном разбросе. |
| Ф12-33 | I | `TestF12_33_SecondFactorRefusals` различает вызовы проверяющих и пропуск ожидания. При включённом измерении сравнивает девять заданных пар среди 11 вариантов входа и повышения уровня сессии. |
| Ф12-35 | I | Пробы `F12_35` в пакетах конфигурации, пользовательских сессий и HTTP проверяют чтение материала, операторскую диагностику и код ошибки. |
| Ф12-38 | I + P | Подсчёт пересылок, подмену заголовков, проверку сессии и объявление шести маршрутов проверяет внешний шлюз с дублёром службы. |

## Повторение проверок

```sh
python3 .github/scripts/newman-suite-debt.py
python3 tests/newman/scripts/validate-cases.py
go test -count=1 -run 'TestLogin_(F3_43|PWV03)' ./internal/handler/loginlanehttp
KACHO_REGISTRATION_TIMING=1 go test -count=1 -v -run 'TestRegister(Integration_F4_14|Timing_F4_)' ./internal/apps/kaname/api/registration
KANAME_FACTOR_TIMING=1 go test -count=1 -v -run '^TestF12_33_' ./internal/apps/kaname/api/humansession
KACHO_LOGIN_TIMING=1 go test -count=1 -v -timeout=60m -run '^TestLogin_F3_31_RefusalTime' ./internal/apps/kaname/api/humansession
```

Переменные в командах включают измерения внутри локального тестового процесса Kaname.
Для HTTP с хранилищем требуется тестовый PostgreSQL. Измерения времени запускаются
по отдельности. Ошибки частоты, ёмкости и превышение допустимого разброса
не подтверждают равенство отказов. Проверка ведомости Newman подтверждает
соответствие уровням, а для результата самих сценариев нужен их прогон.
