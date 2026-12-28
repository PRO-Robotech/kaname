<!-- Сгенерировано scripts/validate-cases.py --write из cases/ и CASES-INDEX-NOTES.md. -->

# kaname — CASES-INDEX

Каталог Newman включает модули `cases/*.py` и `cases/owned/*.py`.
Первые генерирует `scripts/gen.py`. Коллекцию FULL из `owned/` проверяет
`scripts/case-logic-census.py` через тот же генератор. Этот файл —
производный каталог. Его порождает и сверяет с деревом `scripts/validate-cases.py`
(обход источника использует тот же загрузчик, что и генерация коллекций).

**Что держит сверщик.** Каталог содержит каждый ID из модулей генератора.
Итог, число кейсов по модулям и список ID сверяются побайтно с результатом
генерации. Повторные ID и пустой обход дают ошибку. Для исчезнувшего из PR ID
нужна запись в `RETIRED-CASES.json` со ссылкой на Go-тест или снятый RPC.

**Чего сверщик НЕ держит.** Он не судит СМЫСЛ записи: что против
идентификатора написана правда, машинно не решается. Перечень ниже назван
поимённо и пересчитан, но описания у каждого кейса нет — оно живёт в шапке
своего модуля и в самом кейсе. Это сказано вслух, чтобы «каталог зелёный»
не читалось шире сделанного.

Каждый ID приведён целиком, чтобы по нему можно было найти сценарий
в исходном модуле, отчёте Newman и журнале снятия.

## Сверка повторов #656

Из корня репозитория запустите
`python3 -B tests/newman/scripts/case-logic-census.py --require-clean`.
С ключом `--json` отчёт содержит координаты каждого запроса, сопоставления
с Go и назначения для #655. Ведомость `scripts/case-logic-evidence.json`
собрана по исходникам Kaname. Основания сохранения записаны по коллекциям.
Для частичных совпадений отдельно указаны строки утверждений и оставшийся
предмет публичной проверки. Решение по конкретному кейсу имеет приоритет.

Доля дублей равна числу действующих кейсов с вердиктом `duplicate`,
делённому на число всех действующих кейсов. Повторные запросы внутри кейса
и несколько назначений маршрутов не увеличивают его вес. Для `partial`
остаются отдельные публичные проверки. Если есть непроверенные кейсы,
маршруты без сверки или незавершённые переносы в Go, доля остаётся
неопределённой и `--require-clean` возвращает ошибку. Изменение проверенной
коллекции требует повторной сверки. Живые вызовы подтверждают отчёты #655.

В #656 сняты повторные анонимные запросы. Для каждой строки в Newman остался
живой вызов с проверкой HTTP 401 и кода 16 в JSON. В Go те же два утверждения
и выбор RPC проверяет [TestAnonymousCallerHTTPMapping](../../../internal/restfront/anonymous_caller_test.go).
Имена подтестов совпадают со снятыми ID. Для IBT-10 указан отдельный шаг.

| Снятый кейс | Оставшийся вызов |
| --- | --- |
| `IAM-ACC-GT-AUTHZ-ANON-DENY` | `AUTHZ-ACCT-GT-OWN-ANON` |
| `IAM-ACC-LS-AUTHZ-ANON-DENY` | `AUTHZ-ACCT-LS-ANON` |
| `IAM-GRP-CR-AUTHZ-ANON-DENY` | `AUTHZ-GRP-CR-A-ANON` |
| `IAM-GRP-DL-AUTHZ-ANON-DENY` | `AUTHZ-GRP-DL-A-ANON` |
| `IAM-GRP-LS-AUTHZ-ANON-DENY` | `AUTHZ-GRP-LS-A-ANON` |
| `IAM-PRJ-CR-AUTHZ-ANON-DENY` | `AUTHZ-PRJ-CR-A-ANON` |
| `IAM-PRJ-DL-AUTHZ-ANON-DENY` | `AUTHZ-PRJ-DL-A-ANON` |
| `IAM-PRJ-GT-AUTHZ-ANON-DENY` | `AUTHZ-PRJ-GT-A1-ANON` |
| `IAM-PRJ-LS-AUTHZ-ANON-DENY` | `AUTHZ-PRJ-LS-A-ANON` |
| `IAM-PRJ-UP-AUTHZ-ANON-DENY` | `AUTHZ-PRJ-UP-A1-ANON` |
| `IAM-ROL-LS-AUTHZ-ANON` | `AUTHZ-ROLE-LS-ANON` |
| `IAM-SVA-CR-AUTHZ-ANON-DENY` | `AUTHZ-SA-CR-A-ANON` |
| `IAM-SVA-DL-AUTHZ-ANON-DENY` | `AUTHZ-SA-DL-A-ANON` |
| `IAM-SVA-LS-AUTHZ-ANON-DENY` | `AUTHZ-SA-LS-A-ANON` |
| `IAM-USR-GT-AUTHZ-ANON-DENY` | `AUTHZ-USR-GT-A-ANON` |
| `IAM-USR-LS-AUTHZ-ANON-DENY` | `AUTHZ-USR-LS-A-ANON` |
| `IAM-WAI-GT-AUTHZ-ANON-DENY` | `IBT-10-ONLY-FACADE-ISSUED-RS256-IS-ACCEPTED` · `anonymous-is-rejected` |

Всего кейсов: 1318

## Перепись по модулям

| модуль | кейсов |
|---|---:|
| `cases/authz-deny.py` | 293 |
| `cases/authz-failclosed.py` | 3 |
| `cases/basic-access-token.py` | 2 |
| `cases/docker-lane-credential-kind.py` | 2 |
| `cases/iam-access-binding-account-scope.py` | 9 |
| `cases/iam-access-binding-include-revoked.py` | 2 |
| `cases/iam-access-binding-redesign.py` | 19 |
| `cases/iam-access-binding-revocation-reason.py` | 2 |
| `cases/iam-account-redesign.py` | 9 |
| `cases/iam-account.py` | 61 |
| `cases/iam-authz-grant-check-propagation.py` | 10 |
| `cases/iam-flat-authz-vbc.py` | 2 |
| `cases/iam-grant-delegation.py` | 20 |
| `cases/iam-group.py` | 30 |
| `cases/iam-invite-grant-fga.py` | 4 |
| `cases/iam-invite-resend.py` | 4 |
| `cases/iam-list-visibility.py` | 3 |
| `cases/iam-membership-create.py` | 3 |
| `cases/iam-membership-mine.py` | 3 |
| `cases/iam-membership-read.py` | 7 |
| `cases/iam-permission-catalog.py` | 3 |
| `cases/iam-project.py` | 30 |
| `cases/iam-rbac-rules-labels.py` | 2 |
| `cases/iam-rbac-scope-grant.py` | 2 |
| `cases/iam-rbac-subjects.py` | 14 |
| `cases/iam-read-authz-vget.py` | 3 |
| `cases/iam-role-redesign.py` | 10 |
| `cases/iam-role-rights-stay-named.py` | 4 |
| `cases/iam-role.py` | 41 |
| `cases/iam-service-account-creator.py` | 5 |
| `cases/iam-service-account.py` | 25 |
| `cases/iam-subject-privileges-read.py` | 6 |
| `cases/iam-system-class-subjects.py` | 21 |
| `cases/iam-system-grant-visibility.py` | 1 |
| `cases/iam-token-facade-conformance.py` | 5 |
| `cases/iam-user.py` | 45 |
| `cases/iam-whoami.py` | 2 |
| `cases/kaname-access-keys.py` | 57 |
| `cases/kaname-address-verification.py` | 13 |
| `cases/kaname-authorization-code.py` | 13 |
| `cases/kaname-cluster-admins.py` | 17 |
| `cases/kaname-email-change.py` | 4 |
| `cases/kaname-login-lane.py` | 23 |
| `cases/kaname-own-rest-front.py` | 22 |
| `cases/kaname-recovery-lane.py` | 20 |
| `cases/kaname-registration.py` | 2 |
| `cases/kaname-second-factor.py` | 23 |
| `cases/label-revoke-iam.py` | 2 |
| `cases/rbac-subject-channel-equivalence.py` | 8 |
| `cases/rbac-visibility-set.py` | 7 |
| `cases/registry-installation-rid01.py` | 8 |
| `cases/registry-installation-rid02.py` | 4 |
| `cases/registry-installation-rid03.py` | 44 |
| `cases/registry-installation-rid04.py` | 14 |
| `cases/registry-installation-rid05.py` | 30 |
| `cases/registry-installation-rid06.py` | 30 |
| `cases/registry-installation-rid07.py` | 32 |
| `cases/registry-installation-rid08.py` | 6 |
| `cases/registry-installation-rid09.py` | 32 |
| `cases/registry-installation-rid10.py` | 6 |
| `cases/registry-installation-rid11.py` | 128 |
| `cases/registry-installation-rid12.py` | 65 |
| `cases/owned/iam-published-full-positive.py` | 1 |

---

## `cases/authz-deny.py` — 293 кейса

> Case-set authz-deny для kaname.

- `AUTHZ-ACCT-GT-OWN-ANON`
- `AUTHZ-ACCT-GT-CROSS-ANON`
- `AUTHZ-ACCT-UP-OWN-ANON`
- `AUTHZ-ACCT-UP-CROSS-ANON`
- `AUTHZ-ACCT-DL-OWN-ANON`
- `AUTHZ-ACCT-LS-ANON`
- `AUTHZ-ACCT-GT-OWN-NOB`
- `AUTHZ-ACCT-GT-CROSS-NOB`
- `AUTHZ-ACCT-UP-OWN-NOB`
- `AUTHZ-ACCT-UP-CROSS-NOB`
- `AUTHZ-ACCT-DL-OWN-NOB`
- `AUTHZ-ACCT-LS-NOB`
- `AUTHZ-ACCT-GT-OWN-PA1`
- `AUTHZ-ACCT-GT-CROSS-PA1`
- `AUTHZ-ACCT-UP-OWN-PA1`
- `AUTHZ-ACCT-UP-CROSS-PA1`
- `AUTHZ-ACCT-DL-OWN-PA1`
- `AUTHZ-ACCT-LS-PA1`
- `AUTHZ-ACCT-GT-OWN-AAA`
- `AUTHZ-ACCT-GT-CROSS-AAA`
- `AUTHZ-ACCT-UP-OWN-AAA`
- `AUTHZ-ACCT-UP-CROSS-AAA`
- `AUTHZ-ACCT-DL-OWN-AAA`
- `AUTHZ-ACCT-LS-AAA`
- `AUTHZ-ACCT-GT-OWN-AAB`
- `AUTHZ-ACCT-GT-CROSS-AAB`
- `AUTHZ-ACCT-UP-OWN-AAB`
- `AUTHZ-ACCT-UP-CROSS-AAB`
- `AUTHZ-ACCT-DL-OWN-AAB`
- `AUTHZ-ACCT-LS-AAB`
- `AUTHZ-ACCT-GT-OWN-INV`
- `AUTHZ-ACCT-GT-CROSS-INV`
- `AUTHZ-ACCT-UP-OWN-INV`
- `AUTHZ-ACCT-UP-CROSS-INV`
- `AUTHZ-ACCT-DL-OWN-INV`
- `AUTHZ-ACCT-LS-INV`
- `AUTHZ-ACCT-UPFORM-OWN-AAA`
- `AUTHZ-PRJ-CR-A-ANON`
- `AUTHZ-PRJ-CR-B-ANON`
- `AUTHZ-PRJ-GT-A1-ANON`
- `AUTHZ-PRJ-GT-B1-ANON`
- `AUTHZ-PRJ-UP-A1-ANON`
- `AUTHZ-PRJ-UP-B1-ANON`
- `AUTHZ-PRJ-DL-A-ANON`
- `AUTHZ-PRJ-LS-A-ANON`
- `AUTHZ-PRJ-LS-B-ANON`
- `AUTHZ-PRJ-CR-A-NOB`
- `AUTHZ-PRJ-CR-B-NOB`
- `AUTHZ-PRJ-GT-A1-NOB`
- `AUTHZ-PRJ-GT-B1-NOB`
- `AUTHZ-PRJ-UP-A1-NOB`
- `AUTHZ-PRJ-UP-B1-NOB`
- `AUTHZ-PRJ-DL-A-NOB`
- `AUTHZ-PRJ-LS-A-NOB`
- `AUTHZ-PRJ-LS-B-NOB`
- `AUTHZ-PRJ-CR-A-PA1`
- `AUTHZ-PRJ-CR-B-PA1`
- `AUTHZ-PRJ-GT-A1-PA1`
- `AUTHZ-PRJ-GT-B1-PA1`
- `AUTHZ-PRJ-UP-A1-PA1`
- `AUTHZ-PRJ-UP-B1-PA1`
- `AUTHZ-PRJ-DL-A-PA1`
- `AUTHZ-PRJ-LS-A-PA1`
- `AUTHZ-PRJ-LS-B-PA1`
- `AUTHZ-PRJ-CR-A-AAA`
- `AUTHZ-PRJ-CR-B-AAA`
- `AUTHZ-PRJ-GT-A1-AAA`
- `AUTHZ-PRJ-GT-B1-AAA`
- `AUTHZ-PRJ-UP-A1-AAA`
- `AUTHZ-PRJ-UP-B1-AAA`
- `AUTHZ-PRJ-DL-A-AAA`
- `AUTHZ-PRJ-LS-A-AAA`
- `AUTHZ-PRJ-LS-B-AAA`
- `AUTHZ-PRJ-CR-A-AAB`
- `AUTHZ-PRJ-CR-B-AAB`
- `AUTHZ-PRJ-GT-A1-AAB`
- `AUTHZ-PRJ-GT-B1-AAB`
- `AUTHZ-PRJ-UP-A1-AAB`
- `AUTHZ-PRJ-UP-B1-AAB`
- `AUTHZ-PRJ-DL-A-AAB`
- `AUTHZ-PRJ-LS-A-AAB`
- `AUTHZ-PRJ-LS-B-AAB`
- `AUTHZ-PRJ-CR-A-INV`
- `AUTHZ-PRJ-CR-B-INV`
- `AUTHZ-PRJ-GT-A1-INV`
- `AUTHZ-PRJ-GT-B1-INV`
- `AUTHZ-PRJ-UP-A1-INV`
- `AUTHZ-PRJ-UP-B1-INV`
- `AUTHZ-PRJ-DL-A-INV`
- `AUTHZ-PRJ-LS-A-INV`
- `AUTHZ-PRJ-LS-B-INV`
- `AUTHZ-GRP-CR-A-ANON`
- `AUTHZ-GRP-CR-B-ANON`
- `AUTHZ-GRP-GT-A-ANON`
- `AUTHZ-GRP-LS-A-ANON`
- `AUTHZ-GRP-LS-B-ANON`
- `AUTHZ-GRP-DL-A-ANON`
- `AUTHZ-GRP-CR-A-NOB`
- `AUTHZ-GRP-CR-B-NOB`
- `AUTHZ-GRP-GT-A-NOB`
- `AUTHZ-GRP-LS-A-NOB`
- `AUTHZ-GRP-LS-B-NOB`
- `AUTHZ-GRP-DL-A-NOB`
- `AUTHZ-GRP-CR-A-PA1`
- `AUTHZ-GRP-CR-B-PA1`
- `AUTHZ-GRP-GT-A-PA1`
- `AUTHZ-GRP-LS-A-PA1`
- `AUTHZ-GRP-LS-B-PA1`
- `AUTHZ-GRP-DL-A-PA1`
- `AUTHZ-GRP-CR-A-AAA`
- `AUTHZ-GRP-CR-B-AAA`
- `AUTHZ-GRP-GT-A-AAA`
- `AUTHZ-GRP-LS-A-AAA`
- `AUTHZ-GRP-LS-B-AAA`
- `AUTHZ-GRP-DL-A-AAA`
- `AUTHZ-GRP-CR-A-AAB`
- `AUTHZ-GRP-CR-B-AAB`
- `AUTHZ-GRP-GT-A-AAB`
- `AUTHZ-GRP-LS-A-AAB`
- `AUTHZ-GRP-LS-B-AAB`
- `AUTHZ-GRP-DL-A-AAB`
- `AUTHZ-GRP-CR-A-INV`
- `AUTHZ-GRP-CR-B-INV`
- `AUTHZ-GRP-GT-A-INV`
- `AUTHZ-GRP-LS-A-INV`
- `AUTHZ-GRP-LS-B-INV`
- `AUTHZ-GRP-DL-A-INV`
- `AUTHZ-SA-CR-A-ANON`
- `AUTHZ-SA-CR-B-ANON`
- `AUTHZ-SA-GT-A-ANON`
- `AUTHZ-SA-LS-A-ANON`
- `AUTHZ-SA-LS-B-ANON`
- `AUTHZ-SA-DL-A-ANON`
- `AUTHZ-SA-CR-A-NOB`
- `AUTHZ-SA-CR-B-NOB`
- `AUTHZ-SA-GT-A-NOB`
- `AUTHZ-SA-LS-A-NOB`
- `AUTHZ-SA-LS-B-NOB`
- `AUTHZ-SA-DL-A-NOB`
- `AUTHZ-SA-CR-A-PA1`
- `AUTHZ-SA-CR-B-PA1`
- `AUTHZ-SA-GT-A-PA1`
- `AUTHZ-SA-LS-A-PA1`
- `AUTHZ-SA-LS-B-PA1`
- `AUTHZ-SA-DL-A-PA1`
- `AUTHZ-SA-CR-A-AAA`
- `AUTHZ-SA-CR-B-AAA`
- `AUTHZ-SA-GT-A-AAA`
- `AUTHZ-SA-LS-A-AAA`
- `AUTHZ-SA-LS-B-AAA`
- `AUTHZ-SA-DL-A-AAA`
- `AUTHZ-SA-CR-A-AAB`
- `AUTHZ-SA-CR-B-AAB`
- `AUTHZ-SA-GT-A-AAB`
- `AUTHZ-SA-LS-A-AAB`
- `AUTHZ-SA-LS-B-AAB`
- `AUTHZ-SA-DL-A-AAB`
- `AUTHZ-SA-CR-A-INV`
- `AUTHZ-SA-CR-B-INV`
- `AUTHZ-SA-GT-A-INV`
- `AUTHZ-SA-LS-A-INV`
- `AUTHZ-SA-LS-B-INV`
- `AUTHZ-SA-DL-A-INV`
- `AUTHZ-AB-CR-A-ANON`
- `AUTHZ-AB-CR-B-ANON`
- `AUTHZ-AB-GT-A-ANON`
- `AUTHZ-AB-DL-A-ANON`
- `AUTHZ-AB-CR-A-NOB`
- `AUTHZ-AB-CR-B-NOB`
- `AUTHZ-AB-GT-A-NOB`
- `AUTHZ-AB-DL-A-NOB`
- `AUTHZ-AB-CR-A-PA1`
- `AUTHZ-AB-CR-B-PA1`
- `AUTHZ-AB-GT-A-PA1`
- `AUTHZ-AB-DL-A-PA1`
- `AUTHZ-AB-CR-A-AAA`
- `AUTHZ-AB-CR-B-AAA`
- `AUTHZ-AB-GT-A-AAA`
- `AUTHZ-AB-DL-A-AAA`
- `AUTHZ-AB-CR-A-AAB`
- `AUTHZ-AB-CR-B-AAB`
- `AUTHZ-AB-GT-A-AAB`
- `AUTHZ-AB-DL-A-AAB`
- `AUTHZ-AB-CR-A-INV`
- `AUTHZ-AB-CR-B-INV`
- `AUTHZ-AB-GT-A-INV`
- `AUTHZ-AB-DL-A-INV`
- `AUTHZ-ULG04-NONMEMBER-PRJGRP-LIST-EMPTY`
- `AUTHZ-ROLE-LS-ANON`
- `AUTHZ-ROLE-GT-ANON`
- `AUTHZ-ROLE-CR-ANON`
- `AUTHZ-ROLE-UP-ANON`
- `AUTHZ-ROLE-DL-ANON`
- `AUTHZ-ROLE-LS-NOB`
- `AUTHZ-ROLE-GT-NOB`
- `AUTHZ-ROLE-CR-NOB`
- `AUTHZ-ROLE-UP-NOB`
- `AUTHZ-ROLE-DL-NOB`
- `AUTHZ-ROLE-LS-PA1`
- `AUTHZ-ROLE-GT-PA1`
- `AUTHZ-ROLE-CR-PA1`
- `AUTHZ-ROLE-UP-PA1`
- `AUTHZ-ROLE-DL-PA1`
- `AUTHZ-ROLE-LS-AAA`
- `AUTHZ-ROLE-GT-AAA`
- `AUTHZ-ROLE-CR-AAA`
- `AUTHZ-ROLE-UP-AAA`
- `AUTHZ-ROLE-DL-AAA`
- `AUTHZ-ROLE-LS-AAB`
- `AUTHZ-ROLE-GT-AAB`
- `AUTHZ-ROLE-CR-AAB`
- `AUTHZ-ROLE-UP-AAB`
- `AUTHZ-ROLE-DL-AAB`
- `AUTHZ-ROLE-LS-INV`
- `AUTHZ-ROLE-GT-INV`
- `AUTHZ-ROLE-CR-INV`
- `AUTHZ-ROLE-UP-INV`
- `AUTHZ-ROLE-DL-INV`
- `AUTHZ-INV-A-ANON`
- `AUTHZ-INV-B-ANON`
- `AUTHZ-INV-A-NOB`
- `AUTHZ-INV-B-NOB`
- `AUTHZ-INV-A-PA1`
- `AUTHZ-INV-B-PA1`
- `AUTHZ-INV-A-AAA`
- `AUTHZ-INV-B-AAA`
- `AUTHZ-INV-A-AAB`
- `AUTHZ-INV-B-AAB`
- `AUTHZ-INV-A-INV`
- `AUTHZ-INV-B-INV`
- `AUTHZ-INV-FORMA-AAA`
- `AUTHZ-USR-GT-A-ANON`
- `AUTHZ-USR-GT-B-ANON`
- `AUTHZ-USR-LS-A-ANON`
- `AUTHZ-USR-LS-B-ANON`
- `AUTHZ-USR-DL-A-ANON`
- `AUTHZ-USR-GT-A-NOB`
- `AUTHZ-USR-GT-B-NOB`
- `AUTHZ-USR-LS-A-NOB`
- `AUTHZ-USR-LS-B-NOB`
- `AUTHZ-USR-DL-A-NOB`
- `AUTHZ-USR-GT-A-PA1`
- `AUTHZ-USR-GT-B-PA1`
- `AUTHZ-USR-LS-A-PA1`
- `AUTHZ-USR-LS-B-PA1`
- `AUTHZ-USR-DL-A-PA1`
- `AUTHZ-USR-GT-A-AAA`
- `AUTHZ-USR-GT-B-AAA`
- `AUTHZ-USR-LS-A-AAA`
- `AUTHZ-USR-LS-B-AAA`
- `AUTHZ-USR-DL-A-AAA`
- `AUTHZ-USR-GT-A-AAB`
- `AUTHZ-USR-GT-B-AAB`
- `AUTHZ-USR-LS-A-AAB`
- `AUTHZ-USR-LS-B-AAB`
- `AUTHZ-USR-DL-A-AAB`
- `AUTHZ-USR-GT-A-INV`
- `AUTHZ-USR-GT-B-INV`
- `AUTHZ-USR-LS-A-INV`
- `AUTHZ-USR-LS-B-INV`
- `AUTHZ-USR-DL-A-INV`
- `AUTHZ-USR-GT-SELF-CEREMONY`
- `AUTHZ-ESC-SELF-ADMIN-A-ANON`
- `AUTHZ-ESC-SELF-ADMIN-B-ANON`
- `AUTHZ-ESC-SELF-ADMIN-A-NOB`
- `AUTHZ-ESC-SELF-ADMIN-B-NOB`
- `AUTHZ-ESC-SELF-ADMIN-A-PA1`
- `AUTHZ-ESC-SELF-ADMIN-B-PA1`
- `AUTHZ-ESC-SELF-ADMIN-A-AAA`
- `AUTHZ-ESC-SELF-ADMIN-B-AAA`
- `AUTHZ-ESC-SELF-ADMIN-A-AAB`
- `AUTHZ-ESC-SELF-ADMIN-B-AAB`
- `AUTHZ-ESC-SELF-ADMIN-A-INV`
- `AUTHZ-ESC-SELF-ADMIN-B-INV`
- `AUTHZ-ESC-ACCT-HIJACK-ANON`
- `AUTHZ-ESC-ACCT-HIJACK-NOB`
- `AUTHZ-ESC-ACCT-HIJACK-PA1`
- `AUTHZ-ESC-ACCT-HIJACK-AAA`
- `AUTHZ-ESC-ACCT-HIJACK-AAB`
- `AUTHZ-ESC-ACCT-HIJACK-INV`
- `AUTHZ-ESC-CUSTOM-ROLE-ANON`
- `AUTHZ-ESC-CUSTOM-ROLE-NOB`
- `AUTHZ-ESC-CUSTOM-ROLE-PA1`
- `AUTHZ-ESC-CUSTOM-ROLE-AAA`
- `AUTHZ-ESC-CUSTOM-ROLE-AAB`
- `AUTHZ-ESC-CUSTOM-ROLE-INV`
- `AUTHZ-DATA-LEAK-USR-LS-ANON`
- `AUTHZ-DATA-LEAK-USR-LS-NOB`
- `AUTHZ-DATA-LEAK-USR-LS-PA1`
- `AUTHZ-DATA-LEAK-USR-LS-AAA`
- `AUTHZ-DATA-LEAK-USR-LS-AAB`
- `AUTHZ-DATA-LEAK-USR-LS-INV`
- `AUTHZ-REVOKE-ENFORCED-A-INV`

## `cases/authz-failclosed.py` — 3 кейса

> Case-set authz-failclosed — отказ, когда вердикта взять неоткуда.

- `AUTHZ-FAILCLOSED-OPENFGA-DOWN`
- `AUTHZ-FAILCLOSED-LIST-NEVER-EMPTY-200`
- `AUTHZ-FAILCLOSED-UNKNOWN-KEY-TWIN`

## `cases/basic-access-token.py` — 2 кейса

> Case-set basic-access-token — БАЗОВЫЙ ТОКЕН ДОСТУПА (задача kacho#1142).

- `IAM-BAT-SECRET-LIFECYCLE-OK`
- `IAM-BAT-SECRET-TTL-ABOVE-CEILING-NEG`

## `cases/docker-lane-credential-kind.py` — 2 кейса

> Case-set docker-lane-credential-kind — ДОКЕР-ПОЛОСА ПРИНИМАЕТ ОДИН ВИД (kacho#1143).

- `IAM-DOCKER-LANE-BASIC-TOKEN-ONLY`
- `IAM-DOCKER-LANE-ANON-KNOB-UNSET-NEG`

## `cases/iam-access-binding-account-scope.py` — 9 кейсов

> Case-set: «выдачи субъекта в названном аккаунте» одним вызовом (задача kacho#1737).

- `IAM-AB-SIA-01-FANOUT-OK`
- `IAM-AB-SIA-06-DISCRIMINATING-OK`
- `IAM-AB-SIA-02-COMPOSES-WITH-SUBJECT-OK`
- `IAM-AB-SIA-03-COMPOSES-WITH-INCLUDE-REVOKED-OK`
- `IAM-AB-SIA-13-EMPTY-IS-LEGAL-OK`
- `IAM-AB-SIA-10-11-ANTI-ORACLE-OK`
- `IAM-AB-SIA-12-MALFORMED-NEG`
- `IAM-AB-SIA-16-WRONG-PREFIX-NEG`
- `IAM-AB-SIA-14-FORMAT-BEFORE-EMPTY-GRANT-NEG`

## `cases/iam-access-binding-include-revoked.py` — 2 кейса

> Case-set: флаг `includeRevoked` — на КАЖДОЙ поверхности, которая его принимает.

- `IAM-AB-REV-01-BY-ACCOUNT-INCLUDE-REVOKED-OK`
- `IAM-AB-REV-02-BY-ROLE-INCLUDE-REVOKED-OK`

## `cases/iam-access-binding-revocation-reason.py` — 2 кейса

> Case-set: причина отзыва выдачи на крае (`AccessBinding.revocationReason`).

- `IAM-AB-URG-E1-REVOCATION-REASON-VISIBLE-OK`
- `IAM-AB-URG-E2-ACTIVE-HAS-NO-REASON-OK`

## `cases/iam-access-binding-redesign.py` — 19 кейсов

> Case-set для AccessBindingService — IAM-1 REDESIGN (authz-core: scope+target+revoke).

> В #656 снят `IAM-ACB-RD-LS-PAGESIZE-OVER-NEG`. Для `pageSize=2000`
> [TestAccessBindingListPageSizeHTTPMapping](../../../internal/restfront/access_binding_page_size_test.go)
> проверяет HTTP 400, код 3, поле и описание диапазона. Тот же отказ при `-1`
> и ответ 200 при `1000` остаются в `IAM-ACB-RD-LS-PAGESIZE-NEGATIVE-VALUE-NEG`.

- `IAM-ACB-RD-CR-SCOPE-ALLINSCOPE-OK`
- `IAM-ACB-RD-CR-TARGET-RESOURCES-OK`
- `IAM-ACB-RD-CR-NO-TARGET-NEG`
- `IAM-ACB-RD-CR-TARGET-UNKNOWN-TYPE-NEG`
- `IAM-ACB-RD-CR-TARGET-OBJECT-ID-GRAMMAR-NEG`
- `IAM-ACB-RD-CR-TARGET-LIVE-CATALOG-OK`
- `IAM-ACB-RD-CR-TARGET-MISSPELLED-TYPE-NEG`
- `IAM-ACB-RD-CR-SCOPETYPE-REQUIRED-NEG`
- `IAM-ACB-RD-UP-SCOPE-IMMUTABLE-NEG`
- `IAM-ACB-RD-CR-ROLECOVERSTYPE-NEG`
- `IAM-ACB-RD-CR-ROLE-NOTASSIGNABLE-NEG`
- `IAM-ACB-RD-CR-SCOPEID-MALFORMED-NEG`
- `IAM-ACB-RD-DL-HARD-OK`
- `IAM-ACB-RD-REVOKE-SOFT-OK`
- `IAM-ACB-RD-REGRANT-AFTER-REVOKE-OK`
- `IAM-ACB-RD-LS-PAGETOKEN-GARBAGE-NEG`
- `IAM-ACB-RD-LS-PAGESIZE-NEGATIVE-VALUE-NEG`
- `IAM-ACB-RD-LS-FILTER-UNKNOWN-KEY-NEG`
- `IAM-ACB-RD-LS-FILTER-WHITELIST-OK`

## `cases/iam-account-redesign.py` — 9 кейсов

> Case-set для AccountService + ProjectService — IAM-1 REDESIGN (tenancy-tree).

- `IAM-ACC-RD-CR-OWNER-DERIVE-OK`
- `IAM-ACC-RD-CR-OWNER-INBODY-ATTACKER-NEG`
- `IAM-ACC-RD-CR-OWNER-INBODY-SELF-NEG`
- `IAM-ACC-RD-UP-OWNER-IMMUTABLE-NEG`
- `IAM-ACC-RD-CR-SAGA-TWO-ID-OK`
- `IAM-ACC-RD-DL-NONEMPTY-RESTRICT-NEG`
- `IAM-PRJ-RD-CR-UNDER-ACCOUNT-OK`
- `IAM-PRJ-RD-UP-ACCOUNT-IMMUTABLE-NEG`
- `IAM-PRJ-RD-CR-DUP-NAME-PER-ACCOUNT`

## `cases/iam-account.py` — 61 кейс

> В #656 для `IAM-ACC-CR-NEG-OWNER-MISSING` остаётся
> `IAM-ACC-RD-CR-OWNER-INBODY-ATTACKER-NEG` с тем же переданным владельцем.
> HTTP 400, код 3, причину и отсутствие ID операции проверяет также
> [TestAccountCreateOwnerInBodyHTTPMapping](../../../internal/restfront/account_create_validation_test.go).

> Case-set для AccountService.

- `IAM-ACC-CR-CRUD-OK`
- `IAM-ACC-CR-NEG-NAME-INVALID`
- `IAM-ACC-CR-NEG-NAME-DUP`
- `IAM-ACC-CR-AUTHZ-ANON-DENY`
- `IAM-ACC-CR-AUTHZ-OWNER-MISMATCH-DENY`
- `IAM-ACC-CR-BVA-NAME-OVER`
- `IAM-ACC-CR-SEC-INJECTION`
- `IAM-ACC-GT-CRUD-OK`
- `IAM-ACC-GT-NEG-NOTFOUND`
- `IAM-ACC-GT-NEG-ID-MALFORMED`
- `IAM-ACC-GT-AUTHZ-FOREIGN-DENY`
- `IAM-ACC-LS-CRUD-OK`
- `IAM-ACC-LS-AUTHZ-SCOPE-INVITED-ADMIN-SEES`
- `IAM-ACC-LS-AUTHZ-SECL-CROSS-USER-ISOLATION`
- `IAM-ACC-LS-BVA-PAGESIZE-0`
- `IAM-ACC-LS-BVA-PAGESIZE-1`
- `IAM-ACC-LS-BVA-PAGESIZE-MAX`
- `IAM-ACC-LS-BVA-PAGESIZE-OVER`
- `IAM-ACC-LS-NEG-PAGETOKEN-GARBAGE`
- `IAM-ACC-UP-CRUD-OK`
- `IAM-ACC-UP-NEG-NOTFOUND`
- `IAM-ACC-UP-NEG-IMMUTABLE-OWNER`
- `IAM-ACC-UP-NEG-MASK-UNKNOWN`
- `IAM-ACC-UP-AUTHZ-ANON-DENY`
- `IAM-ACC-UP-AUTHZ-NONADMIN-DENY`
- `IAM-ACC-DL-CRUD-OK`
- `IAM-ACC-CR-BVA-NAME-MIN`
- `IAM-ACC-CR-BVA-NAME-MAX`
- `IAM-ACC-DL-NEG-NOTFOUND`
- `IAM-ACC-DL-NEG-HAS-CHILDREN`
- `IAM-ACC-DL-AUTHZ-ANON-DENY`
- `IAM-ACC-DL-AUTHZ-NONOWNER-DENY`
- `IAM-ACC-LSOP-CRUD-OK`
- `IAM-ACC-LSOP-NEG-NOTFOUND`
- `IAM-ACC-LSOP-AUTHZ-ANON-DENY`
- `IAM-ACC-ID-01`
- `IAM-ACC-ID-03`
- `IAM-ACC-ID-04`
- `IAM-ACC-ID-05`
- `IAM-ACC-ID-07`
- `IAM-ACC-ID-08`
- `IAM-ACC-ID-09`
- `IAM-ACC-ID-10`
- `IAM-ACC-ID-12`
- `IAM-ACC-ID-13`
- `IAM-ACC-ID-15`
- `IAM-ACC-ID-16`
- `IAM-ACC-ID-19`
- `IAM-ACC-ID-28`
- `IAM-ACC-ID-30`
- `IAM-ACC-ID-32`
- `IAM-ACC-ID-37`
- `IAM-ACC-ID-20`
- `IAM-ACC-ID-21`
- `IAM-ACC-ID-22`
- `IAM-ACC-ID-23`
- `IAM-ACC-ID-25`
- `IAM-ACC-F4-29-RESERVED-PREFIX-ON-CREATE`
- `IAM-ACC-SUSPENSION-OWNER`
- `IAM-ACC-F4-30-RESERVED-PREFIX-ON-RENAME`
- `IAM-ACC-IDP-R4-LIFECYCLE`

## `cases/iam-authz-grant-check-propagation.py` — 10 кейсов

> Atomic grant→FGA-Check propagation regression suite.

- `AUTHZGCP-OP-GET-ANON-DENY`
- `AUTHZGCP-OP-CANCEL-ANON-DENY`
- `AUTHZGCP-SAKEY-SECRET-NOT-LEAKED`
- `AUTHZGCP-BIND-LIST-BY-SUBJECT-FOREIGN-DENY`
- `AUTHZGCP-BIND-LIST-BY-SCOPE-SCOPED`
- `AUTHZGCP-BIND-DELETE-BY-ADMIN-ALLOW`
- `AUTHZGCP-BIND-DELETE-BY-STRANGER-DENY`
- `AUTHZGCP-SAKEY-CREATEDBY-NOT-SPOOFABLE`
- `AUTHZGCP-AB-CREATE-CHECK-VISIBLE`
- `AUTHZGCP-AB-DELETE-CHECK-INVISIBLE`

## `cases/iam-flat-authz-vbc.py` — 2 кейса

> Case-set for the flat verb-bearing authz model (iam) — black-box

- `IAM-VBC-ACB-UNSPECIFIED-SUBJECT-DERIVE`
- `IAM-VBC-ACB-BAD-PREFIX-SUBJECT`

## `cases/iam-grant-delegation.py` — 20 кейсов

> Case-set: делегирование права выдавать на собственном фронте службы (GD-E1…GD-E5).

- `IAM-GD-E1-DELEGATION-CREATE-GET-REVOKE-OK`
- `IAM-GD-E2-DELEGATE-CANNOT-DELEGATE-DENIED`
- `IAM-GD-E3-DELEGATE-GRANT-CARRIES-DELEGATION-OK`
- `IAM-GD-E4-DELEGATE-ROLE-OUTSIDE-DENIED`
- `IAM-GD-E5-DELEGATE-REVOKE-DELETE-PASS-THE-LISTENER`
- `IAM-GD-1011-GROUP-CONTAINS-DELEGATE-DENIED`
- `IAM-GD-1011-GROUP-WITHOUT-DELEGATE-ALLOWED`
- `IAM-GDU-EXPAND-ROLE-ALLOWED`
- `IAM-GDU-EXPAND-TARGET-ALLOWED`
- `IAM-GDU-EXPAND-SUBJECT-ALLOWED`
- `IAM-GDU-NARROW-ROLE-DENIED`
- `IAM-GDU-CROSS-MODULE-TARGET-DENIED`
- `IAM-GDU-EMPTY-SUBJECT-DENIED`
- `IAM-GDU-OWNER-UPDATE-ALLOWED`
- `IAM-GDU-DELEGATE-UPDATE-DENIED`
- `IAM-GDU-ANONYMOUS-DENIED`
- `IAM-GDU-ACR1-DENIED`
- `IAM-GDU-MACHINE-AUTHORITY-DENIED`
- `IAM-GDU-REPEAT-UNCHANGED`
- `IAM-GDU-REVOKED-UPDATE-DENIED`

## `cases/iam-group.py` — 30 кейсов

> Case-set для GroupService + member management.

- `IAM-GRP-CR-CRUD-OK`
- `IAM-GRP-CR-NEG-NAME-INVALID`
- `IAM-GRP-CR-NEG-ACCOUNT-MISSING`
- `IAM-GRP-CR-AUTHZ-NONADMIN-DENY`
- `IAM-GRP-GT-CRUD-OK`
- `IAM-GRP-GT-NEG-NOTFOUND`
- `IAM-GRP-GT-AUTHZ-FOREIGN-DENY`
- `IAM-GRP-LS-CRUD-OK`
- `IAM-GRP-LS-AUTHZ-SCOPE-FILTER`
- `IAM-GRP-LS-BVA-PAGESIZE-0`
- `IAM-GRP-LS-BVA-PAGESIZE-1`
- `IAM-GRP-LS-BVA-PAGESIZE-MAX`
- `IAM-GRP-LS-BVA-PAGESIZE-OVER`
- `IAM-GRP-UP-CRUD-OK`
- `IAM-GRP-UP-NEG-NOTFOUND`
- `IAM-GRP-UP-AUTHZ-NONADMIN-DENY`
- `IAM-GRP-UP-AUTHZ-DELEGATED-ADMIN-ALLOW`
- `IAM-GRP-AM-CRUD-OK`
- `IAM-GRP-AM-IDEMPOTENT-DUP`
- `IAM-GRP-AM-NEG-MEMBER-MISSING`
- `IAM-GRP-AM-AUTHZ-NONADMIN-DENY`
- `IAM-GRP-RM-CRUD-OK`
- `IAM-GRP-RM-IDEMPOTENT-NOT-MEMBER`
- `IAM-GRP-RM-AUTHZ-NONADMIN-DENY`
- `IAM-GRP-LM-CRUD-OK`
- `IAM-GRP-LM-NEG-NOTFOUND`
- `IAM-GRP-LM-AUTHZ-FOREIGN-DENY`
- `IAM-GRP-DL-CRUD-OK`
- `IAM-GRP-DL-NEG-NOTFOUND`
- `IAM-GRP-LSOP-CRUD-OK`

## `cases/iam-invite-grant-fga.py` — 4 кейса

> RC-1 — anchor-grant FGA materialization (e2e, black-box) — GREEN BY THE RIGHT REASON.

- `INVGRANT-TE1-ACCOUNT-ANCHOR-VIEWER-RC1`
- `INVGRANT-TE2-CROSS-ACCOUNT-PROJECT-INVISIBLE`
- `INVGRANT-TE3-ARMNAMES-ACCOUNT-PARITY`
- `INVGRANT-TE4-PROJECT-ANCHOR-VIEWER-RC1`

## `cases/iam-invite-resend.py` — 4 кейса

> Повторная отправка письма приглашения — UserService.ResendInvite (приёмка ID-MAIL-1, §10 п. 9; MAIL-36, MAIL-37, MAIL-38, MAIL-25).

- `IAM-USR-RESEND-OK`
- `IAM-USR-RESEND-SAME-OUTCOME`
- `IAM-USR-RESEND-NEG-NOT-IN-ACCOUNT`
- `IAM-USR-RESEND-NEG-MALFORMED-ID`

## `cases/iam-list-visibility.py` — 3 кейса

> Case-set iam-list-visibility — страница списка есть страница ВИДИМОГО (задача kacho#645).

- `IAM-645-LIST-VISIBLE-PAGE-PROJECTS`
- `IAM-645-LIST-VISIBLE-PAGE-ACCOUNTS`
- `IAM-645-LIST-VISIBLE-PAGE-USERS`

## `cases/iam-membership-create.py` — 3 кейса

> Case-set создания членства (kaname#181; IAM-ID-1 §4 S3.2, сценарии -01/-02/-05).

- `IAM-ID1-MBR-CREATE-OK`
- `IAM-ID1-MBR-CREATE-SECOND-ACCOUNT`
- `IAM-ID1-MBR-CREATE-NEG-AUTHZ`

## `cases/iam-membership-mine.py` — 3 кейса

> Case-set СВОЕГО списка членств (IAM-ID-2, стадия S2; kaname#206).

- `IAM-ID2-MINE-INVITED-OK`
- `IAM-ID2-MINE-PAGINATION`
- `IAM-ID2-MINE-NEG-ANON`

## `cases/iam-membership-read.py` — 7 кейсов

> Чтение членства (IAM-ID-2, стадия S1) и профиля по его идентификатору (IAM-ID-1-31, стадия S3.1).

- `IAM-ID2-LIST-CRUD-OK`
- `IAM-ID2-INVITED-PENDING-OK`
- `IAM-ID2-NEG-FOREIGN-ACCOUNT`
- `IAM-ID2-NEG-FORM`
- `IAM-ID2-NEG-PAGINATION`
- `IAM-ID2-ORACLE-EMPTY`
- `IAM-ID2-ORACLE-GET-404`

## `cases/iam-permission-catalog.py` — 3 кейса

> Case-set: PermissionCatalogService.ListPermissionCatalog.

- `CONF-G-01-catalog-happy`
- `NEG-G-02-catalog-anonymous-unauthenticated`
- `CONF-G-03-catalog-retired-successor`

## `cases/iam-project.py` — 30 кейсов

> Case-set для ProjectService.

>
> Публичную проверку снятого `IAM-PRJ-CR-NEG-NAME-DUP` сохраняет
> `IAM-PRJ-RD-CR-DUP-NAME-PER-ACCOUNT`. Сервис принимает второй Create в том же
> аккаунте. При чтении этой операции кейс проверяет код 6 и полный текст ошибки.
> Тот же сценарий проверяет успешный Create с таким именем в другом аккаунте.
> Go-тест читает сохранённую операцию по её ID и проверяет, что исходная запись
> сохранила ID и описание, а второй проект не появился.
> [Сценарий Newman](../cases/iam-account-redesign.py) ·
> [Go-тест](../../../internal/apps/kaname/api/project/create_duplicate_name_integration_test.go)

- `IAM-PRJ-CR-CRUD-OK`
- `IAM-PRJ-CR-NEG-NAME-INVALID`
- `IAM-PRJ-CR-NEG-ACCOUNT-MISSING`
- `IAM-PRJ-CR-AUTHZ-NONADMIN-DENY`
- `IAM-PRJ-CR-BVA-NAME-MIN`
- `IAM-PRJ-CR-BVA-NAME-MAX`
- `IAM-PRJ-CR-BVA-NAME-OVER`
- `IAM-PRJ-GT-CRUD-OK`
- `IAM-PRJ-GT-NEG-NOTFOUND`
- `IAM-PRJ-GT-AUTHZ-FOREIGN-DENY`
- `IAM-PRJ-LS-CRUD-OK`
- `IAM-PRJ-LS-AUTHZ-INVITED-ADMIN-SEES`
- `IAM-PRJ-LS-AUTHZ-SECL-CROSS-USER-ISOLATION`
- `IAM-PRJ-LS-NEG-PAGINATION-CONSISTENT`
- `IAM-PRJ-LS-BVA-PAGESIZE-0`
- `IAM-PRJ-LS-BVA-PAGESIZE-1`
- `IAM-PRJ-LS-BVA-PAGESIZE-MAX`
- `IAM-PRJ-LS-BVA-PAGESIZE-OVER`
- `IAM-PRJ-UP-CRUD-OK`
- `IAM-PRJ-UP-NEG-NOTFOUND`
- `IAM-PRJ-UP-NEG-IMMUTABLE-ACCOUNT`
- `IAM-PRJ-UP-AUTHZ-NONADMIN-DENY`
- `IAM-PRJ-DL-CRUD-OK`
- `IAM-PRJ-DL-NEG-NOTFOUND`
- `IAM-PRJ-DL-NEG-HAS-CHILDREN`
- `IAM-PRJ-DL-NEG-MALFORMED-PREFIX`
- `IAM-PRJ-DL-AUTHZ-NONEMPTY-DENY-FIRST`
- `IAM-PRJ-DL-STATE-REFUSAL-KEEPS-GRANTS`
- `IAM-PRJ-LSOP-CRUD-OK`
- `IAM-PRJ-LSOP-NEG-NOTFOUND`

## `cases/iam-rbac-rules-labels.py` — 2 кейса

> RBAC rules model — black-box matchLabels suite.

- `RBACLBL-FED-ACCEPTED`
- `RBACLBL-IAMTYPE-ACCEPTED`

## `cases/iam-rbac-scope-grant.py` — 2 кейса

> RBAC explicit model — black-box FGA Check matrix.

- `RBACSG-ESCALATION-CLOSED`
- `RBACSG-PER-VERB`

## `cases/iam-rbac-subjects.py` — 14 кейсов

> RBAC rules model — black-box subjects[] / ExpandAccess / ListByRole suite.

- `RBACSUBJ-CR-MULTI-OK`
- `RBACSUBJ-CR-VAL-SUBJECTS-EMPTY`
- `RBACSUBJ-CR-VAL-SUBJECTS-OVER32`
- `RBACSUBJ-PROJ-NEWAUTHOR-LEGACY-FILLED`
- `RBACSUBJ-PROJ-LEGACYAUTHOR-SUBJECTS-FILLED`
- `RBACSUBJ-LISTBYROLE-OK`
- `RBACSUBJ-LISTBYROLE-VAL-MALFORMED`
- `RBACSUBJ-LISTBYROLE-UNAUTH`
- `RBACSUBJ-EXPAND-GROUP-OK`
- `RBACSUBJ-GROUP-GRANTS-MEMBER-OK`
- `RBACSUBJ-EXPAND-UNAUTH`
- `RBACSUBJ-EXPAND-FOREIGN-DENIED`
- `RBACSUBJ-EXPAND-VAL-PAIR`
- `RBACSUBJ-EXPAND-VAL-RELATION`

## `cases/iam-read-authz-vget.py` — 3 кейса

> Case-set для read-authz v_get (iam) — black-box через api-gateway.

- `IAM-RDAUTHZ-ACC-GT-GRANTED-NONOWNER-OK`
- `IAM-RDAUTHZ-ACC-GT-NONGRANTED-DENY`
- `IAM-RDAUTHZ-ACC-GT-NONEXISTENT-EQ-DENIED`

## `cases/iam-role-redesign.py` — 10 кейсов

> Case-set для RoleService — IAM-1 REDESIGN (authz-core: definitionTier + catalog).

- `IAM-ROL-RD-CR-DEFINITIONTIER-OK`
- `IAM-ROL-RD-CR-DEFINITIONTIER-EMPTY-TIERTYPE-NEG`
- `IAM-ROL-RD-CR-LEGACY-BOTH-SCOPES-XOR-NEG`
- `IAM-ROL-RD-GT-NO-COMPILED-PERMISSIONS`
- `IAM-ROL-RD-CR-PERMISSIONS-INPUT-REJECT-NEG`
- `IAM-ROL-RD-CR-EMPTY-RULES-REJECT-NEG`
- `IAM-ROL-RD-LS-CANONICAL-CATALOG-OK`
- `IAM-ROL-RD-UP-SYSTEM-IMMUTABLE-NEG`
- `IAM-ROL-RD-DL-SYSTEM-NEG`
- `IAM-ROL-RD-CR-UNKNOWN-RESOURCE-TOKEN-NEG`

## `cases/iam-role.py` — 41 кейс

> В #656 проверки `IAM-ROLE-F52-PERMS-REJECTED` и `IAM-ROL-CR-NEG-PERMISSIONS-REJECTED`
> сохраняет `IAM-ROL-RD-CR-PERMISSIONS-INPUT-REJECT-NEG`. Для `IAM-ROL-CR-RULES-EMPTY-DENY`
> остаётся `IAM-ROL-RD-CR-EMPTY-RULES-REJECT-NEG`, для `IAM-ROL-CR-NEG-BOTH-SCOPES` —
> `IAM-ROL-RD-CR-LEGACY-BOTH-SCOPES-XOR-NEG`. Запросы того же администратора
> проверяют HTTP 400, код 3 и точный текст отказа. Те же ответы проверяет
> [TestRoleCreateValidationHTTPMapping](../../../internal/restfront/role_create_validation_test.go).
>
> Вместо `IAM-ROL-LS-BVA-PAGESIZE-MAX` тот же GET с `pageSize=1000` в
> `IAM-ROL-RD-LS-CANONICAL-CATALOG-OK` проверяет HTTP 200 и содержимое ответа.
> [TestRoleListMaxPageSizeHTTP](../../../internal/apps/kaname/api/role/list_page_size_http_test.go)
> проверяет HTTP 200 на верхней границе.

> Case-set для RoleService.

- `IAM-ROL-CR-CRUD-OK`
- `IAM-ROL-CR-NEG-NAME-INVALID`
- `IAM-ROL-CR-NEG-RULE-INVALID`
- `IAM-ROL-CR-NEG-MODULE-UNKNOWN`
- `IAM-ROL-CR-AUTHZ-FOREIGN-ACCOUNT-DENY`
- `IAM-ROL-CR-AUTHZ-ANON-DENY`
- `IAM-ROL-CR-AUTHZ-NONADMIN-DENY`
- `IAM-ROL-GT-CRUD-OK`
- `IAM-ROL-GT-NEG-NOTFOUND`
- `IAM-ROL-GT-NEG-FOREIGN-CUSTOM-404`
- `IAM-ROL-LS-SYSTEM-ONLY-NO-ACCOUNT`
- `IAM-ROL-LS-SYSTEM-PLUS-CUSTOM-WITH-ACCOUNT`
- `IAM-ROL-LS-NEG-NO-FOREIGN-CUSTOM`
- `IAM-ROL-LS-BVA-PAGESIZE-0`
- `IAM-ROL-LS-BVA-PAGESIZE-1`
- `IAM-ROL-LS-BVA-PAGESIZE-OVER`
- `IAM-ROL-UP-CRUD-OK`
- `IAM-ROL-UP-NEG-SYSTEM-NO-PATH`
- `IAM-ROL-UP-NEG-NOTFOUND`
- `IAM-ROL-UP-AUTHZ-NONADMIN-DENY`
- `IAM-ROL-DL-CRUD-OK`
- `IAM-ROL-DL-NEG-SYSTEM`
- `IAM-ROL-DL-NEG-IN-USE`
- `IAM-ROL-DL-AUTHZ-NONADMIN-DENY`
- `IAM-ROL-LSOP-CRUD-OK`
- `IAM-ROL-LSOP-NEG-PAGE-TOKEN-GARBAGE`
- `IAM-ROL-CR-RULES-VERB-STAR-OK`
- `IAM-ROL-CR-RULES-MODULE-STAR-DENY`
- `IAM-ROL-CR-RULES-RESOURCE-STAR-DENY`
- `IAM-ROL-CR-RULES-FEEDGATE-IAMROLE-OK`
- `IAM-ROL-CR-RULES-FEEDGATE-IAMPROJECT-OK`
- `IAM-ROL-CR-RULES-XOR-DENY`
- `IAM-ROL-CR-RULES-CAP-OVER-DENY`
- `IAM-ROLE-F52-RULES-PUBLIC`
- `IAM-ROL-CR-PROJECT-SCOPED`
- `IAM-ROL-CR-NEG-NO-SCOPE`
- `IAM-ROL-UP-T33-LABELS-OK`
- `IAM-ROL-CR-T33-NEG-BADLABELS`
- `IAM-ROL-GET-SRCI03-NEW-ID-OK`
- `IAM-ROL-GET-SRCI04-OLD-ID-REFUSED`
- `IAM-ROL-AB-SRCI08-SUPERUSER-NEW-ID`

## `cases/iam-service-account.py` — 25 кейсов

> Case-set для ServiceAccountService.

- `IAM-SVA-CR-CRUD-OK`
- `IAM-SVA-CR-NEG-NAME-INVALID`
- `IAM-SVA-CR-NEG-NAME-DUP`
- `IAM-SVA-CR-NEG-PROJECT-MISSING`
- `IAM-SVA-CR-AUTHZ-NONADMIN-DENY`
- `IAM-SVA-GT-CRUD-OK`
- `IAM-SVA-GT-NEG-NOTFOUND`
- `IAM-SVA-GT-AUTHZ-FOREIGN-DENY`
- `IAM-SVA-LS-CRUD-OK`
- `IAM-SVA-LS-AUTHZ-SCOPE-NONMEMBER-EMPTY`
- `IAM-SVA-LS-BVA-PAGESIZE-0`
- `IAM-SVA-LS-BVA-PAGESIZE-1`
- `IAM-SVA-LS-BVA-PAGESIZE-MAX`
- `IAM-SVA-LS-BVA-PAGESIZE-OVER`
- `IAM-SVA-UP-CRUD-OK`
- `IAM-SVA-UP-NEG-NOTFOUND`
- `IAM-SVA-UP-NEG-IMMUTABLE-PROJECT`
- `IAM-SVA-UP-AUTHZ-NONADMIN-DENY`
- `IAM-SVA-DL-CRUD-OK`
- `IAM-SVA-DL-NEG-NOTFOUND`
- `IAM-SVA-LSOP-CRUD-OK`
- `IAM-SVA-LSOP-NEG-NOTFOUND`
- `IAM-SVA-DIS-CRUD-OK`
- `IAM-SVA-DIS-NEG-NOTFOUND`
- `IAM-SVA-DIS-NEG-CROSS-ACCOUNT`

## `cases/iam-subject-privileges-read.py` — 6 кейсов

> Case-set чтения ПРИВИЛЕГИЙ названного субъекта чёрным ящиком (задача kacho#1438).

- `IAM-ACB-LSP-SELF-OK`
- `IAM-ACB-LSP-ADMIN-NARROWED`
- `IAM-ACB-LSP-STRANGER-DENY`
- `IAM-ACB-LSP-DENY-NO-ORACLE`
- `IAM-ACB-LSP-VAL`
- `IAM-ACB-LSP-PAGE-BEFORE-IDENTITY`

## `cases/iam-system-class-subjects.py` — 21 кейс

> Case-set: «аноним» и «вошедший» — системный класс субъекта привязки прав.

- `SC01-CLASS-GRANT-CREATED`
- `SC02-UNKNOWN-CLASS-NAME`
- `SC03-EMPTY-CLASS-NAME`
- `SC04-CLASS-AND-USER`
- `SC05-DUPLICATE-CLASS`
- `SC06-SECOND-ACTIVE-ALREADY-EXISTS`
- `SC07-LEGACY-PAIR-ACCEPTS-CLASS`
- `SC08-CLASS-NOT-GROUP-MEMBER`
- `SC09-CLASS-NOT-CLUSTER-ADMIN`
- `SC14-AUTHENTICATED-NOT-A-SPEAKER`
- `SC15-WILDCARD-NOT-A-SPEAKER`
- `SC17-LIST-BY-CLASS`
- `SC40-SYSTEM-GRANT-MOVED`
- `SC19-AUTHENTICATED-ALL-IN-SCOPE-REFUSED`
- `SC20-NO-AUTHORITY-NO-CLASS-GRANT`
- `SC21-WRITE-ROLE-REFUSED`
- `SC22-BOUND-ROLE-REFUSES-WRITE-VERB`
- `SC24-ANONYMOUS-ALL-IN-SCOPE-REFUSED`
- `SC27-SERVICE-ACCOUNT-GRANTS-TO-CLASS`
- `SC28-CLUSTER-CLASS-GRANT-UNREACHABLE`
- `SC53-CLUSTER-ADMINS-NO-CLASS-ROW`

## `cases/iam-system-grant-visibility.py` — 1 кейс

> Case-set: встроенный доступ платформы ВИДЕН на поверхности выдач.

- `IAM-ACB-SYSGRANT-VISIBLE-OK`

## `cases/iam-token-facade-conformance.py` — 5 кейсов

> Case-set: iam is the SINGLE FACADE to the token signer (#59, Phase C).

- `IBT-04-FACADE-VERIFIES-THE-BEARER-THE-EDGE-ACCEPTS`
- `IBT-05-CREDENTIAL-LIFECYCLE-THROUGH-FACADE-RPCS`
- `IBT-13-PRINCIPAL-CLAIMS-STAMPED-BY-THE-FACADE-HOOK`
- `IBT-10-ONLY-FACADE-ISSUED-RS256-IS-ACCEPTED`
- `IAM-BAT-REVOKE-CONF-REVOKEDAT-SECONDS`

## `cases/iam-user.py` — 45 кейсов

> Case-set для UserService.

- `IAM-USR-GT-CRUD-OK`
- `IAM-USR-GT-NEG-NOTFOUND`
- `IAM-USR-GT-AUTHZ-FOREIGN-DENY`
- `IAM-USR-LS-CRUD-OK`
- `IAM-USR-LS-AUTHZ-SCOPE-NONMEMBER-EMPTY`
- `IAM-USR-SETUP-INVITE-INV-TO-B`
- `IAM-USR-LS-AUTHZ-MEMBER-NO-OVERSHOW`
- `IAM-USR-LS-BVA-PAGESIZE-0`
- `IAM-USR-LS-BVA-PAGESIZE-1`
- `IAM-USR-LS-BVA-PAGESIZE-MAX`
- `IAM-USR-LS-BVA-PAGESIZE-OVER`
- `IAM-USR-INV-CRUD-OK`
- `IAM-USR-INV-NEG-EMAIL-INVALID`
- `IAM-USR-INV-NEG-ROLE-MISSING`
- `IAM-USR-INV-IDEM-REINVITE`
- `IAM-USR-INV-AUTHZ-ANON-DENY`
- `IAM-USR-INV-AUTHZ-NONADMIN-DENY`
- `IAM-USR-INV-FLOW-INVITEE-GETS-ACCESS`
- `IAM-USR-DL-CRUD-OK`
- `IAM-USR-DL-NEG-ACTIVE-BINDINGS`
- `IAM-USR-DL-NEG-LEVEL-1`
- `IAM-USR-DL-NEG-OWNS-ACCOUNTS`
- `IAM-USR-DL-FLOW-TENANT-LEAVES`
- `IAM-USR-DL-FLOW-CLOUD-REMOVES-TENANT`
- `IAM-USR-DL-NEG-NOTFOUND`
- `IAM-USR-DL-AUTHZ-ANON-DENY`
- `IAM-USR-DL-AUTHZ-NONADMIN-DENY`
- `IAM-USR-UP-CRUD-OK-LABELS`
- `IAM-USR-UP-NEG-IMMUTABLE-EXTERNALID`
- `IAM-USR-BLK-NEG-PENDING`
- `IAM-USR-UBK-NEG-PENDING`
- `IAM-USR-BLK-NEG-NOTFOUND`
- `IAM-USR-BLK-AUTHZ-ANON-DENY`
- `IAM-USR-BLK-NEG-CROSS-ACCOUNT`
- `IAM-USR-GOV-NEG-ACCOUNT-ADMIN`
- `IAM-USR-EXCL-CRUD-OK`
- `IAM-USR-EXCL-NEG-CROSS-ACCOUNT`
- `IAM-USR-EXCL-NEG-LIVE-GRANT`
- `IAM-USR-RMID-NEG-ACCOUNT-ADMIN`
- `IAM-USR-IDENTITY-GLOBAL-TWO-ACCOUNTS`
- `IAM-USR-TOK-ACTAS-NEG-INVITER`
- `IAM-USR-TOK-ACTAS-POS-SELF`
- `IAM-USR-TOK-READ-POS-SELF`
- `IAM-USR-TOK-READ-NEG-ACCOUNT-ADMIN`
- `IAM-USR-TOK-READ-NEG-TENANT`

## `cases/iam-whoami.py` — 2 кейса

> Case-set для AuthorizeService.WhoAmI.

- `IAM-WAI-GT-CRUD-OK`
- `IAM-WAI-GT-CRUD-NOB`

## `cases/label-revoke-iam.py` — 2 кейса

> IAM-native label clear via updateMask=labels — revokes ARM_LABELS grant (e2e, black-box).

- `IAM-LBLCLEAR-PROJECT-EMPTY-01`
- `IAM-LBLREVOKE-PROJECT-01`

## `cases/rbac-subject-channel-equivalence.py` — 8 кейсов

> RBAC explicit model — subject-channel equivalence black-box suite.

- `IAM-CH-USER-EQUIV-OK`
- `IAM-CH-GRP-EQUIV-OK`
- `IAM-CH-GRP-MEMBERSHIP-FLIP-OK`
- `IAM-CH-GRP-NONMEMBER-DENY`
- `IAM-CH-GRP-REVOKE-BINDING-OK`
- `IAM-CH-SA-EQUIV-OK`
- `IAM-CH-SA-USER-ISOLATION-DENY`
- `IAM-CH-USER-SA-ISOLATION-DENY`

## `cases/rbac-visibility-set.py` — 7 кейсов

> RBAC explicit model — exact-set visibility invariants black-box suite.

- `IAM-SET-PRJ-LABEL-EXACT-OK`
- `IAM-SET-PRJ-LIST-READ-PARITY`
- `IAM-SET-SVA-LABEL-EXACT-OK`
- `IAM-SET-ROL-LABEL-EXACT-OK`
- `IAM-SET-GRP-LABEL-EXACT-OK`
- `IAM-SET-SVA-LIST-READ-PARITY`
- `IAM-SET-GRP-LIST-READ-PARITY`

## `cases/kaname-authorization-code.py` — 13 кейсов

> `IAM-AUTHCODE-BVA-STATE-AT-FLOOR` повторял вход и положительный контроль
> `authorize-state-22-control` из `IAM-AUTHCODE-NEG-STATE-BELOW-FLOOR`.
> [TestLINEA1_30_StateAtOrAboveFloorIssuesCode](../../../cmd/kaname/ceremony_authorize_integration_test.go)
> проверяет 302, цель, единственный непустой code, единственный исходный
> state и отсутствие error. Шаги формы и входа дополнительно проверяют
> [TestLane_F3_35 и TestLane_F3_01](../../../internal/handler/loginlanehttp/handler_test.go).

> Церемония `authorization_code` нашими силами (приёмка LINE-A-1, kaname#423):
> точка авторизации и полосы `authorization_code`/`refresh_token` поверхности
> выдачи службы; человек входит полосой входа, выданный токен принимает
> собственный публичный фронт. Адресуется `iamRegistryTokenBaseUrl`,
> `loginLaneBaseUrl` и `ownRestBaseUrl`; конфиденциальных клиентов набор не
> заводит, а читает посеянными (`oauthClient*`, `oauthOtherClient*`,
> `oauthRedirectUri*`). Непосеянный ключ — «условие не создано» помеченным
> утверждением. Коллекцию запускает задание `chart-own` в части `entry`
> процесса `e2e-newman.yml`.

- `IAM-AUTHCODE-OK-ISSUE-EXCHANGE-ACCEPT`
- `IAM-AUTHCODE-NEG-STATE-BELOW-FLOOR`
- `IAM-AUTHCODE-NEG-NO-SESSION`
- `IAM-AUTHCODE-NEG-REDIRECT-UNREGISTERED`
- `IAM-AUTHCODE-NEG-PKCE-MISSING-OR-PLAIN`
- `IAM-AUTHCODE-NEG-WRONG-VERIFIER`
- `IAM-AUTHCODE-NEG-CLIENT-UNAUTHENTICATED`
- `IAM-AUTHCODE-NEG-CODE-REPLAY-REVOKES`
- `IAM-AUTHCODE-NEG-REDIRECT-MISMATCH`
- `IAM-AUTHCODE-NEG-FOREIGN-CLIENT`
- `IAM-AUTHCODE-OK-REFRESH-ROTATES`
- `IAM-AUTHCODE-NEG-REFRESH-REPLAY-REVOKES-FAMILY`
- `IAM-AUTHCODE-NEG-CODE-EXPIRED`

## `cases/kaname-login-lane.py` — 23 кейса

> Вместо `IAM-LOGINLANE-NEG-WRONG-PASSWORD` те же четыре утверждения
> проверяет шаг `f02-wrong-password` в `IAM-LOGINLANE-NEG-REFUSAL-ONE-FOR-ALL`
> с положительным контролем. Для HTTP 401, кода 16, текста и отсутствия
> Set-Cookie есть [проверка обработчика](../../../internal/handler/loginlanehttp/handler_test.go).
> [Проверка службы](../../../internal/apps/kaname/api/humansession/usecase_test.go)
> `TestLogin_F3_02_OneRefusalForEveryCause` различает причины отказа.

> Полоса входа паролем и наша сессия (Ф3, kacho#1269): собственный слушатель
> формы службы, поднимается только посадкой `own` и допускает ровно край по SAN
> клиентского листа. Адресуется `loginLaneBaseUrl`; на автономном стенде посадки
> `external` переменная пуста ПО ПОСАДКЕ, и каждый шаг уходит в «условие не
> создано» помеченным утверждением — не в зелёное и не в красное. Гоняет набор
> задание `chart-own` процесса `e2e-newman.yml`: стенд чарта посадки `own` с
> листом края и посевом человека (`stand-chart.sh`, `seed_login_lane.py`), а
> «Дано» PWV-01/02 — посевом хранимых значений (`seed_stored_value.py`), «Дано»
> FP-12 (личность без пароля с ключом) — посевом `seed_key_person.py` той же
> подкоманды; провенанс и числа замеров — `docs/RESULTS.md`, разделы о полосе
> входа паролем.

- `IAM-LOGINLANE-OK-CSRF-ISSUED`
- `IAM-LOGINLANE-OK-LOGIN-LOGOUT-REPRESENT`
- `IAM-LOGINLANE-NEG-CSRF-MISSING`
- `IAM-LOGINLANE-NEG-REFUSAL-ONE-FOR-ALL`
- `IAM-LOGINLANE-OK-LOGIN-EMAIL-CASE-FOLDED`
- `IAM-LOGINLANE-NEG-FORM-FIELDS`
- `IAM-LOGINLANE-OK-UNVERIFIED-LOGIN`
- `IAM-LOGINLANE-OK-COOKIE-HOST-ONLY`
- `IAM-LOGINLANE-OK-TWO-SESSIONS-DISTINCT`
- `IAM-LOGINLANE-OK-LOGOUT-SAME-ANSWER`
- `IAM-LOGINLANE-OK-PASSWORD-CHANGE-ROUNDTRIP`
- `IAM-LOGINLANE-NEG-PASSWORD-CHANGE-REFUSALS`
- `IAM-LOGINLANE-NEG-NEW-PASSWORD-RULE`
- `IAM-LOGINLANE-SEC-FORWARDED-PRINCIPAL-IGNORED`
- `IAM-LOGINLANE-NEG-RATE-BY-ADDRESS`
- `IAM-LOGINLANE-NEG-RATE-ADDRESS-CASE-FOLDED`
- `IAM-LOGINLANE-OK-RATE-RESET-ON-SUCCESS`
- `IAM-LOGINLANE-NEG-RATE-BY-SOURCE`
- `IAM-LOGINLANE-OK-NOT-COUNTED`
- `IAM-LOGINLANE-OK-STORED-FORMAT-A`
- `IAM-LOGINLANE-OK-STORED-FORMAT-B`
- `IAM-LOGINLANE-OK-FP12-KEY-PERSON-ENROLLS-PASSWORD`
- `IAM-LOGINLANE-CONF-BACKUP-CODE-LOGIN`

## `cases/kaname-recovery-lane.py` — 20 кейсов

> Восстановление доступа кодом по почте (Ф5, kacho#1271): два глагола на том же
> слушателе формы, что вход. Адресуется `loginLaneBaseUrl`; на автономном стенде
> посадки `external` переменная пуста ПО ПОСАДКЕ — «условие не создано». Код
> завершения набор берёт из письма у приёмника писем стенда (`standMailboxUrl`,
> дверь `GET /codes`), людей заводит сам — регистрацией и подтверждением адреса.
> Гоняет набор задание `chart-own` процесса `e2e-newman.yml` тем же вызовом
> прогонщика, что набор входа, после него. Блокировку личности (Ф5-17, Ф5-25)
> зовёт надзор облака стенда — своего человека с `system_admin` и вторым
> фактором кладёт посев церемонии (kaname#468); его предъявитель кейс куёт сам.
> Окна частоты запроса кода (Ф5-26, Ф5-27) и возраст неотправленного письма
> (Ф5-14) кейсы читают клетками слушателя метрик процесса (`standMetricsUrl`);
> величины окон и адресата с заполненным окном приглашения кладёт посев
> `seed_mail_pace.py`, задержку приёма — дверь `POST /hold` приёмника писем.
> Полоса «личность без способа входа» (Ф5-29…32, Ф5-34; AWI-12; kaname#468)
> идёт по личностям `ACTIVE` без единого способа входа в форме «после переноса» —
> их кладёт посев `seed_wayless_person.py`: продукт такую личность не производит.
> Молчащий почтовый узел (Ф5-12) — дверь `POST /silence` приёмника писем стенда.

- `IAM-RECOVERY-OK-REQUEST-SAME-ANSWER`
- `IAM-RECOVERY-NEG-WRONG-CODE`
- `IAM-RECOVERY-NEG-CSRF-MISSING`
- `IAM-RECOVERY-OK-CODE-IN-TIME`
- `IAM-RECOVERY-NEG-CODE-SECOND-TIME`
- `IAM-RECOVERY-NEG-RATE-LIMIT`
- `IAM-RECOVERY-OK-NEW-PASSWORD-SIGNS-IN`
- `IAM-RECOVERY-OK-ENDS-EVERY-SESSION`
- `IAM-RECOVERY-NEG-BLOCKED-STAYS-BLOCKED`
- `IAM-RECOVERY-OK-COMPLETION-RESETS-AS-FULL-LOGIN`
- `IAM-RECOVERY-OK-UNDELIVERED-AGE-VISIBLE`
- `IAM-RECOVERY-NEG-PACED-PER-RECIPIENT`
- `IAM-RECOVERY-NEG-PACED-PER-SOURCE`
- `IAM-RECOVERY-OK-WAYLESS-UNVERIFIED-GETS-CODE`
- `IAM-RECOVERY-OK-WAYLESS-FIRST-PASSWORD-VERIFIES-ADDRESS`
- `IAM-RECOVERY-NEG-BLOCKED-UNVERIFIED-WITH-PASSWORD-NO-CODE`
- `IAM-RECOVERY-OK-WAYLESS-COMPLETION-CREATES-THE-ROW`
- `IAM-RECOVERY-NEG-PENDING-WITHOUT-PASSWORD-NO-CODE`
- `IAM-RECOVERY-OK-SILENT-MAIL-NODE-SAME-ANSWER`
- `IAM-RECOVERY-OK-UNVERIFIED-ADDRESS-CLAIMED`

## `cases/kaname-registration.py` — 2 кейса

> Регистрация нашей полосой (Ф4, kacho#1270): глагол `POST /iam/v1/auth/register`
> собственного слушателя формы и сессия, которую он выдаёт. Адресуется
> `loginLaneBaseUrl`; человека набор заводит сам — адрес свой у прогона, домен
> берётся у адреса человека посева, сам человек посева не трогается. На
> автономном стенде посадки `external` переменная пуста ПО ПОСАДКЕ — «условие не
> создано». Гоняет набор задание `chart-own` процесса `e2e-newman.yml` тем же
> вызовом прогонщика, что вход и второй фактор, последним.

- `IAM-REG-OK-FIRST-REGISTRATION-AND-SESSION`
- `IAM-REG-NEG-OCCUPIED-ADDRESS-REFUSED`

## `cases/kaname-access-keys.py` — 57 кейсов

> Ключи доступа (Ф7, kaname#268, приёмка `access-keys-are-ours.md` ред. 15):
> шесть глаголов `AccessKeyService` на собственном фронте службы
> (`ownRestBaseUrl`) — церемония регистрации, перечень, снятие, испытание
> предъявления и утверждение. Аутентификатор подставной, в песочнице
> прогонщика: RSA 2048 (`RS256`) подписью `BigInt`, CBOR вручную, аттестация
> `none`. Людей набор заводит сам регистрацией и подтверждает адрес кодом из
> письма (`standMailboxUrl`); токен человека — нашей церемонией (вход → код →
> обмен) через `loginLaneBaseUrl` и `iamRegistryTokenBaseUrl` с клиентом посева
> церемонии. Имя доверяющей стороны, перечни происхождений и алгоритмов и
> потолок ключей набор берёт из `deploy/values.prod.yaml` при генерации.
> Гоняет набор задание `chart-own` процесса `e2e-newman.yml` тем же вызовом
> прогонщика, последним.
>
> Вход без пароля ключом доступа (Ф13, kaname#643, приёмка
> `passwordless-login-with-access-key.md`): два глагола полосы формы
> (`access-key/begin`, `access-key/login`) на `loginLaneBaseUrl` тем же
> подставным аутентификатором; единый отказ входа сверяется побайтово с отказом
> неверному паролю. «Личность без пароля» кладёт посев стенда
> (`seed_key_person.py`, приставка `f13Person`); код по времени — функцией набора
> второго фактора, разбором его модуля.
>
> Способ уровня «2» заводится и снимается сессией «2» (kaname#747, приёмка
> `level-two-is-enrolled-at-level-two.md`): люди набора, заводящие первый ключ,
> сперва заводят код и входят паролем с кодом; кейсы `*-KN747-*` — сценарии
> KN747-01…11, -13…16: регистрация и снятие ключа и заведение кода у человека с
> ключом из сессии «1» — указание повысить уровень (`401`, код 16, вызов с
> `acr_values="2"`), из сессии «2» — проходят; восстановление доступа обходного
> пути к ключу не даёт; свежесть судится после уровня. «Дано» KN747-15/16
> (сессии старше окна свежести) заводит ПЕРВЫЙ кейс модуля, исход судится в
> конце — окно выжидает весь набор.


> Сброс способов входа администратором облака (kaname#925): LMR-01, LMR-03…05
> приёмки `cloud-administrator-resets-login-methods.md` ред. 5 и Ф12-30 приёмки
> второго фактора — на собственном фронте службы; администратор облака — надзор
> облака посева церемонии стенда чарта, распорядители и посторонний — свои люди
> кейса с кодом по времени.

- `IAM-ACCESSKEY-OK-KN747-15-16-GIVEN-SESSIONS`
- `IAM-ACCESSKEY-OK-REGISTRATION-CHALLENGE-NAMES-THE-CONTRACT`
- `IAM-ACCESSKEY-OK-REGISTER-LIST-ASSERT`
- `IAM-ACCESSKEY-NEG-REGISTRATION-CHALLENGE-AXIS`
- `IAM-ACCESSKEY-NEG-CEREMONY-RESULT-AXES`
- `IAM-ACCESSKEY-NEG-ASSERTION-SINGLE-REFUSAL`
- `IAM-ACCESSKEY-NEG-FOREIGN-KEY-AND-FOREIGN-CHALLENGE`
- `IAM-ACCESSKEY-BVA-CEILING`
- `IAM-ACCESSKEY-OK-PASSWORD-AND-KEY-ROWS-INDEPENDENT`
- `IAM-ACCESSKEY-BVA-CHALLENGE-EXPIRY`
- `IAM-ACCESSKEY-NEG-REVOKE-REFUSALS-AND-REVOKE`
- `IAM-AKLOGIN-NEG-PERSON-WITHOUT-KEY-ROW`
- `IAM-AKLOGIN-OK-CHALLENGE-NAMES-NOBODY`
- `IAM-AKLOGIN-NEG-BEGIN-FORM`
- `IAM-AKLOGIN-OK-SIGN-IN-WITHOUT-PASSWORD`
- `IAM-AKLOGIN-NEG-LOGIN-FORM`
- `IAM-AKLOGIN-NEG-CHALLENGE-REPLACED`
- `IAM-AKLOGIN-NEG-CHALLENGE-ONE-TIME`
- `IAM-AKLOGIN-NEG-LOGIN-FORM-KIND`
- `IAM-AKLOGIN-BVA-BEGIN-BY-SOURCE`
- `IAM-AKLOGIN-BVA-KEY-LOGIN-RESETS-ADDRESS-COUNT`
- `IAM-AKLOGIN-OK-TWO-LANES-INDEPENDENT`
- `IAM-AKLOGIN-OK-LEVEL-COPIES-READ-THE-RECORD`
- `IAM-AKLOGIN-OK-SECOND-FACTOR-AND-KEY-SESSIONS`
- `IAM-AKLOGIN-OK-PASSWORDLESS-PERSON`
- `IAM-AKLOGIN-SEC-RECOVERY-OF-PASSWORDLESS-PERSON-LEVEL-ONE`
- `IAM-AKLOGIN-OK-KEY-LOGIN-OVER-LIVE-SESSION`
- `IAM-AKLOGIN-SEC-REVOKE-ENDS-OTHER-SESSIONS`
- `IAM-AKLOGIN-NEG-ONE-REFUSAL-EVERY-CAUSE`
- `IAM-AKLOGIN-OK-CLEANUP-KEYS`
- `IAM-ACCESSKEY-NEG-KN747-04-LEVEL-ONE-WITHOUT-CODE`
- `IAM-ACCESSKEY-NEG-KN747-02-CODE-NOT-PRESENTED`
- `IAM-ACCESSKEY-OK-KN747-01-REGISTER-AT-LEVEL-TWO`
- `IAM-ACCESSKEY-NEG-KN747-03-FINISH-FROM-LEVEL-ONE`
- `IAM-ACCESSKEY-NEG-KN747-09-REVOKE-AT-LEVEL-ONE`
- `IAM-ACCESSKEY-OK-KN747-10-REVOKE-AT-LEVEL-TWO`
- `IAM-ACCESSKEY-OK-KN747-11-KEY-LOGIN-STILL-LEVEL-TWO`
- `IAM-ACCESSKEY-NEG-KN747-13-RECOVERY-SESSION-LEVEL-ONE`
- `IAM-ACCESSKEY-OK-KN747-14-RECOVERY-SESSION-WITH-CODE`
- `IAM-ACCESSKEY-OK-KN747-05-ENROLL-WITHOUT-KEY-AT-LEVEL-ONE`
- `IAM-ACCESSKEY-NEG-KN747-06-ENROLL-WITH-KEY-AT-LEVEL-ONE`
- `IAM-ACCESSKEY-NEG-KN747-07-CONFIRM-FROM-LEVEL-ONE`
- `IAM-ACCESSKEY-OK-KN747-08-CONFIRM-FROM-KEY-SESSION`
- `IAM-ACCESSKEY-NEG-KN747-15-STALE-LEVEL-TWO`
- `IAM-ACCESSKEY-NEG-KN747-16-STALE-LEVEL-ONE`
- `IAM-ACCESSKEY-OK-SUA-GIVEN-PASSWORD-AND-KEY`
- `IAM-ACCESSKEY-OK-SUA-03-KEY-RAISES-TO-LEVEL-TWO`
- `IAM-ACCESSKEY-OK-SUA-04-KEY-WITHOUT-BACKUP-RAISES-TO-LEVEL-THREE`
- `IAM-ACCESSKEY-NEG-SUA-13-KEY-FROM-A-FOREIGN-ORIGIN`
- `IAM-ACCESSKEY-NEG-SUA-16-CHALLENGE-OF-ANOTHER-SESSION`
- `IAM-ACCESSKEY-NEG-SUA-21-NO-KEY-IS-REGISTERED`
- `IAM-ACCESSKEY-BVA-SUA-70-SIXTH-PRESENTATION-REFUSED`
- `IAM-ACCESSKEY-OK-SUA-CLEANUP-KEYS`
- `IAM-ACCESSKEY-OK-LMR-01-ADMIN-RESET-REMOVES-EVERY-KEY`
- `IAM-ACCESSKEY-NEG-LMR-04-NOTHING-TO-RESET`
- `IAM-ACCESSKEY-OK-LMR-05-RECOVERY-AFTER-RESET`
- `IAM-ACCESSKEY-AUTHZ-LMR-03-F12-30-ADMIN-RESET-RIGHTS`

## `cases/kaname-address-verification.py` — 13 кейсов

> Подтверждение адреса и положение подтверждения (kaname#456, приёмка
> `access-beyond-login-needs-a-verified-address.md`, позиции уровня E): сессия
> человека с неподтверждённым адресом, что ей доступно, запрос письма и
> предъявление кода — на том же слушателе формы, что вход. Адресуется
> `loginLaneBaseUrl`, код письма читает у приёмника писем стенда
> (`standMailboxUrl`, `GET /codes`); людей набор заводит сам регистрацией.
> Отсутствие письма судит барьер — письмо, законно запрошенное тем же человеком
> позже (письма одному человеку уходят в порядке постановки), а интервал между
> письмами ждёт по `Retry-After` ответа службы. На автономном стенде посадки
> `external` переменная пуста ПО ПОСАДКЕ — «условие не создано». Гоняет набор
> задание `chart-own` процесса `e2e-newman.yml` тем же вызовом прогонщика,
> последним. Свои сессии (kaname#634, OS-16) — перечень, выход из выбранной и
> из всех, кроме текущей, — живут здесь же: им нужен тот же свежий человек с
> подтверждённым адресом; служба стенда без этих путей (404) — «условие не
> создано».


> Текст отказа, называющий снимающий его шаг (EV-14), и позиции регистрации Ф4,
> наблюдаемые снимком «кто я» и чтениями фронта под токеном нашей церемонии
> (Ф4-01, Ф4-11…13, Ф4-21…23, Ф4-26; kaname#925).

- `IAM-ADDRVERIFY-OK-REGISTRATION-OPENS-THE-POSITION`
- `IAM-ADDRVERIFY-OK-LETTER-ONLY-ON-REQUEST`
- `IAM-ADDRVERIFY-OK-LOGOUT-FOR-BOTH`
- `IAM-ADDRVERIFY-NEG-PASSWORD-CHANGE-REFUSED`
- `IAM-ADDRVERIFY-OK-CORRECT-CODE-IN-TIME`
- `IAM-ADDRVERIFY-OK-REFUSAL-NAMES-THE-STEP-THAT-LIFTS-IT`
- `IAM-ADDRVERIFY-NEG-WRONG-CODE`
- `IAM-ADDRVERIFY-OK-INVITEE-SNAPSHOT-NAMES-TWO-ACCOUNTS`
- `IAM-ADDRVERIFY-OK-REGISTRATION-HAS-FOUR-CONSEQUENCES`
- `IAM-ADDRVERIFY-OK-FIRST-ACTION-IN-OWN-ACCOUNT`
- `IAM-ADDRVERIFY-NEG-REGISTRATION-REFUSAL-HIDES-OCCUPANCY-AND-PACE`
- `IAM-ADDRVERIFY-OK-INVITEE-REGISTERS-BY-THE-SAME-LANE`
- `IAM-ADDRVERIFY-OK-OWN-SESSIONS-LISTED-AND-ENDED`

## `cases/kaname-email-change.py` — 4 кейса

> Смена адреса почты с подтверждением с нового адреса (kaname#635, приёмка
> `email-change-is-confirmed-from-the-new-address.md`, позиции уровня E EC-25…EC-27 и EC-35):
> запрос смены и предъявление кода на том же слушателе формы, что вход. Адресуется
> `loginLaneBaseUrl`, коды писем читает у приёмника писем стенда (`standMailboxUrl`,
> `GET /codes`); людей набор заводит сам регистрацией и подтверждением адреса.
> Отсутствие письма на занятый адрес судит барьер — письмо, законно запрошенное тем
> же человеком позже; интервал ждёт по `Retry-After` ответа службы, несвежесть сессии —
> по окну свежести профиля. EC-35 (редакция 3, kaname#770): у человека с кодом по
> времени сессия «1» получает указание повысить уровень, после повышения кодом
> следующей ступени тот же запрос проходит. Без посадки `own` либо приёмника писем —
> «условие не создано». Гоняет набор задание `chart-own` процесса `e2e-newman.yml` тем же вызовом
> прогонщика.

- `IAM-EMAILCHANGE-OK-CHANGE-END-TO-END`
- `IAM-EMAILCHANGE-NEG-TAKEN-ADDRESS-INDISTINGUISHABLE`
- `IAM-EMAILCHANGE-NEG-STALE-SESSION-STEP-UP`
- `IAM-EMAILCHANGE-NEG-LEVEL-TWO-HOLDER-STEP-UP`

## `cases/kaname-second-factor.py` — 23 кейса

> Второй фактор (Ф12, kacho#1281): шесть глаголов семейства на том же слушателе
> формы, что вход, и поле `secondFactor` формы входа. Адресуется `loginLaneBaseUrl`;
> на автономном стенде посадки `external` переменная пуста ПО ПОСАДКЕ — «условие
> не создано». Код по времени вычисляет посев из `secret` ответа `enroll`;
> последний принятый шаг набор держит сам, и код, которому в окне ±1 ещё нет
> ступени старше принятой, ждёт её опросом признака формы с настоящей паузой.
> Кейсы идут одним человеком посева по состояниям строки: нет → `pending` →
> `active` → снят. Гоняет набор задание `chart-own` процесса `e2e-newman.yml` тем
> же вызовом прогонщика, что вход и восстановление, последним (kaname#417);
> утверждения набора значений удостоверений не печатают — держит
> `scripts/second_factor_assertion_values_test.py`. Пять последних кейсов
> (Ф12-19, Ф12-31, Ф12-32, Ф12-46 и кейс окна профиля) заводят своих людей —
> регистрацией, подтверждением адреса кодом из письма (`standMailboxUrl`) и
> заведением фактора, — и человека посева не трогают. Последний ждёт окна
> профиля (`addressWindow`, `selfServiceFreshness`) одним ожиданием на четыре
> ветви (kaname#480): Ф12-31 (г), Ф12-09, Ф12-10, отказ по свежести Ф12-32 и
> Ф12-04 (а).

- `IAM-2FA-NEG-NOT-ENROLLED-STATE`
- `IAM-2FA-OK-ENROLL-PENDING-IS-NOT-A-METHOD`
- `IAM-2FA-OK-ENROLL-CONFIRM-LOGIN-LEVEL2`
- `IAM-2FA-OK-BACKUP-CODE-STEP-UP`
- `IAM-2FA-OK-LOGIN-WITH-BACKUP-CODE`
- `IAM-2FA-OK-BACKUP-CODE-ONCE-EACH`
- `IAM-2FA-OK-STEP-UP-TOTP-AND-REPLAY`
- `IAM-2FA-OK-REGENERATE-BACKUP-CODES`
- `IAM-2FA-OK-BACKUP-CODES-EXHAUSTED`
- `IAM-2FA-BVA-TOTP-WINDOW`
- `IAM-2FA-NEG-REMOVE-REFUSALS`
- `IAM-2FA-OK-REMOVE-BY-CODE`
- `IAM-2FA-NEG-FORMS-AND-STATE`
- `IAM-2FA-OK-ASSURANCE-NAMES-WHAT-IS-MISSING`
- `IAM-2FA-NEG-FIRST-FACTOR-SUCCESS-DOES-NOT-RESET`
- `IAM-2FA-NEG-CODE-GUESSING-RATE`
- `IAM-2FA-OK-REFUSALS-ARE-NOT-ATTEMPTS`
- `IAM-2FA-CONF-BACKUP-CODE-SET-READ-AND-CONFIRM`
- `IAM-2FA-CONF-BACKUP-CODE-SET-STEP-UP`
- `IAM-2FA-CONF-BACKUP-CODE-SET-REGENERATE`
- `IAM-2FA-CONF-BACKUP-CODE-SET-REMOVE`
- `IAM-2FA-CONF-BACKUP-CODE-SET-ONE-TYPE-SWEEP`
- `IAM-2FA-BVA-PROFILE-WINDOW-ELAPSED`

## `cases/kaname-cluster-admins.py` — 17 кейсов

> Публичный близнец `ClusterService` — администраторы кластера на публичной
> поверхности (kaname#661, приёмка ADM-CA): те же сценарии, то же право
> `system_admin` на синглтоне кластера и тот же порог, что у внутренней службы;
> каждый отказ — в паре с близнецом, отличающимся одним фактом.

- `CAP-01-LIST-ADMINS`
- `CAP-02-GET-CLUSTER`
- `CAP-03-GRANT-HUMAN`
- `CAP-04-REGRANT-IDEMPOTENT`
- `CAP-05-REVOKE`
- `CAP-06-REGRANT-AFTER-REVOKE`
- `CAP-07-NO-GRANT-NO-ACCESS`
- `CAP-08-ASSURANCE-FLOOR`
- `CAP-09-ANONYMOUS`
- `CAP-10-MALFORMED-INPUT`
- `CAP-11-ABSENT-HUMAN`
- `CAP-12-SUBJECT-BARRED`
- `CAP-13-REVOKE-NON-ADMIN`
- `CAP-14-NO-SELF-REVOKE`
- `CAP-17-MACHINE-SUBJECT`
- `CAP-20-ONE-WRITE-PATH`
- `CAP-21-FRONT-SEPARATION`

## `cases/kaname-own-rest-front.py` — 22 кейса

> Собственный REST-фронт службы (KAN-REST-1): два сокета, а не один с разбором
> пути. Адресуется ОТДЕЛЬНЫМИ переменными окружения — край платформы и
> собственный фронт суть разные поверхности, и одно значение на обе сделало бы
> вердикт прогона функцией того, чей стенд поднят.
>
> Код 5 различителем здесь НЕ является: промах маршрутизатора и сокрытие
> существования несут его оба. Различает текст, и каждое отрицание идёт в паре с
> положительным контролем на том же фронте и тем же путём на соседнем.

- `IAM-OWNREST-OK-PUBLIC-ALIVE`
- `IAM-OWNREST-NEG-INTERNAL-ON-PUB`
- `IAM-OWNREST-OK-INTERNAL-ON-INT`
- `IAM-OWNREST-NEG-UNKNOWN-PATH`
- `IAM-OWNREST-NEG-METHOD-MISMATCH`
- `IAM-OWNREST-NEG-BAD-CREDENTIAL`
- `IAM-OWNREST-NEG-SELF-NAMED`
- `IAM-OWNREST-NEG-GARBAGE-CURSOR`
- `IAM-OWNREST-OK-OPERATION-POLL`
- `IAM-OWNREST-NEG-FOREIGN-OBJECT`
- `IAM-OWNREST-NEG-ANONYMOUS`
- `IAM-OWNREST-NEG-PAGE-SIZE`
- `IAM-OWNREST-NEG-FOREIGN-OPERATION`
- `IAM-OWNREST-NEG-FOREIGN-MUTATION`
- `IAM-OWNREST-LSP-04-NEGATIVE-PAGE-SIZE`
- `IAM-OWNREST-LSP-05-ZERO-PAGE-SIZE`
- `IAM-OWNREST-LSP-06-OVER-MAX-PAGE-SIZE`
- `IAM-OWNREST-LSP-07-MAX-PAGE-SIZE`
- `IAM-OWNREST-LSP-08-FORMAT-BEFORE-AUTHORITY`
- `IAM-OWNREST-LSP-09-FOREIGN-DENIED`
- `IAM-OWNREST-LSP-MALFORMED-PAGE-TOKEN`
- `IAM-OWNREST-LSP-LEGACY-PAGE-TOKEN`

## `cases/iam-service-account-creator.py` — 5 кейсов

- `IAM-SAC-GR-AUTHZ-E1`
- `IAM-SAC-CR-CRUD-E2`
- `IAM-SAC-CR-AUTHZ-E3`
- `IAM-SAC-KEY-AUTHZ-E4`
- `IAM-SAC-CR-AUTHZ-E5`

## `cases/iam-role-rights-stay-named.py` — 4 кейса

ESC-E1…E4 приёмки role-rights-stay-within-what-is-named, редакция 4.

- `IAM-ESC-E1`
- `IAM-ESC-E2`
- `IAM-ESC-E3`
- `IAM-ESC-E4`

## `cases/registry-installation-rid08.py` — 6 кейсов

Полные публичные последствия шести фаз RID08 в том же native-мире; состояние и токен выдаёт владеющий integration-производитель. Каждый кейс обязателен для общей приёмки.

- `registry-installation-rid08-FIRST-N3`
- `registry-installation-rid08-REPEAT-N4`
- `registry-installation-rid08-EMPTY-N0`
- `registry-installation-rid08-LATE-FAULT-N0`
- `registry-installation-rid08-FAULT-TWIN-N3`
- `registry-installation-rid08-RETRY-N3`

## `cases/registry-installation-rid02.py` — 4 кейса

Публичные снимки до и после перестановки осей в тех же S1/S2 мирах; полные страницы и Get сверяются с независимым primary-снимком.

- `registry-installation-rid02-S1-BEFORE-REORDER`
- `registry-installation-rid02-S1-AFTER-REORDER`
- `registry-installation-rid02-S2-BEFORE-REORDER`
- `registry-installation-rid02-S2-AFTER-REORDER`

## `cases/registry-installation-rid09.py` — 32 кейса

Публичные снимки до и после preflight для всех четырёх ошибок, обоих порядков манифестов и законных близнецов; каталог, роли, SA, группы, членства, привязки и доверенности сверяются с primary.

- `registry-installation-rid09-ROLEIDS-M1-M2-NEGATIVE-BEFORE`
- `registry-installation-rid09-ROLEIDS-M1-M2-NEGATIVE-AFTER`
- `registry-installation-rid09-ROLEIDS-M1-M2-TWIN-BEFORE`
- `registry-installation-rid09-ROLEIDS-M1-M2-TWIN-AFTER`
- `registry-installation-rid09-ROLEIDS-M2-M1-NEGATIVE-BEFORE`
- `registry-installation-rid09-ROLEIDS-M2-M1-NEGATIVE-AFTER`
- `registry-installation-rid09-ROLEIDS-M2-M1-TWIN-BEFORE`
- `registry-installation-rid09-ROLEIDS-M2-M1-TWIN-AFTER`
- `registry-installation-rid09-TARGETTYPES-M1-M2-NEGATIVE-BEFORE`
- `registry-installation-rid09-TARGETTYPES-M1-M2-NEGATIVE-AFTER`
- `registry-installation-rid09-TARGETTYPES-M1-M2-TWIN-BEFORE`
- `registry-installation-rid09-TARGETTYPES-M1-M2-TWIN-AFTER`
- `registry-installation-rid09-TARGETTYPES-M2-M1-NEGATIVE-BEFORE`
- `registry-installation-rid09-TARGETTYPES-M2-M1-NEGATIVE-AFTER`
- `registry-installation-rid09-TARGETTYPES-M2-M1-TWIN-BEFORE`
- `registry-installation-rid09-TARGETTYPES-M2-M1-TWIN-AFTER`
- `registry-installation-rid09-SUBJECTTYPES-M1-M2-NEGATIVE-BEFORE`
- `registry-installation-rid09-SUBJECTTYPES-M1-M2-NEGATIVE-AFTER`
- `registry-installation-rid09-SUBJECTTYPES-M1-M2-TWIN-BEFORE`
- `registry-installation-rid09-SUBJECTTYPES-M1-M2-TWIN-AFTER`
- `registry-installation-rid09-SUBJECTTYPES-M2-M1-NEGATIVE-BEFORE`
- `registry-installation-rid09-SUBJECTTYPES-M2-M1-NEGATIVE-AFTER`
- `registry-installation-rid09-SUBJECTTYPES-M2-M1-TWIN-BEFORE`
- `registry-installation-rid09-SUBJECTTYPES-M2-M1-TWIN-AFTER`
- `registry-installation-rid09-DELEGATE-M1-M2-NEGATIVE-BEFORE`
- `registry-installation-rid09-DELEGATE-M1-M2-NEGATIVE-AFTER`
- `registry-installation-rid09-DELEGATE-M1-M2-TWIN-BEFORE`
- `registry-installation-rid09-DELEGATE-M1-M2-TWIN-AFTER`
- `registry-installation-rid09-DELEGATE-M2-M1-NEGATIVE-BEFORE`
- `registry-installation-rid09-DELEGATE-M2-M1-NEGATIVE-AFTER`
- `registry-installation-rid09-DELEGATE-M2-M1-TWIN-BEFORE`
- `registry-installation-rid09-DELEGATE-M2-M1-TWIN-AFTER`

## `cases/registry-installation-rid10.py` — 6 кейсов

Публичное состояние после частичного применения, восстановления и в независимых законных близнецах. Полная история доверенности, выдачи и операций сверяется с primary; операции читает их настоящий создатель.

- `registry-installation-rid10-FAULT-PARTIAL`
- `registry-installation-rid10-FAULT-RECOVERED`
- `registry-installation-rid10-FAULT-TWIN`
- `registry-installation-rid10-RETIREMENT-PARTIAL`
- `registry-installation-rid10-RETIREMENT-RECOVERED`
- `registry-installation-rid10-RETIREMENT-TWIN`

## `cases/registry-installation-rid07.py` — 32 кейса

> Публичное наблюдение конфликтующих и совпадающих осей до и после повторного применения в S1/S2.

- `registry-installation-rid07-ROLEIDS-S1-NEGATIVE-BEFORE`
- `registry-installation-rid07-ROLEIDS-S1-NEGATIVE-AFTER`
- `registry-installation-rid07-ROLEIDS-S1-TWIN-BEFORE`
- `registry-installation-rid07-ROLEIDS-S1-TWIN-AFTER`
- `registry-installation-rid07-ROLEIDS-S2-NEGATIVE-BEFORE`
- `registry-installation-rid07-ROLEIDS-S2-NEGATIVE-AFTER`
- `registry-installation-rid07-ROLEIDS-S2-TWIN-BEFORE`
- `registry-installation-rid07-ROLEIDS-S2-TWIN-AFTER`
- `registry-installation-rid07-TARGETTYPES-S1-NEGATIVE-BEFORE`
- `registry-installation-rid07-TARGETTYPES-S1-NEGATIVE-AFTER`
- `registry-installation-rid07-TARGETTYPES-S1-TWIN-BEFORE`
- `registry-installation-rid07-TARGETTYPES-S1-TWIN-AFTER`
- `registry-installation-rid07-TARGETTYPES-S2-NEGATIVE-BEFORE`
- `registry-installation-rid07-TARGETTYPES-S2-NEGATIVE-AFTER`
- `registry-installation-rid07-TARGETTYPES-S2-TWIN-BEFORE`
- `registry-installation-rid07-TARGETTYPES-S2-TWIN-AFTER`
- `registry-installation-rid07-SUBJECTTYPES-S1-NEGATIVE-BEFORE`
- `registry-installation-rid07-SUBJECTTYPES-S1-NEGATIVE-AFTER`
- `registry-installation-rid07-SUBJECTTYPES-S1-TWIN-BEFORE`
- `registry-installation-rid07-SUBJECTTYPES-S1-TWIN-AFTER`
- `registry-installation-rid07-SUBJECTTYPES-S2-NEGATIVE-BEFORE`
- `registry-installation-rid07-SUBJECTTYPES-S2-NEGATIVE-AFTER`
- `registry-installation-rid07-SUBJECTTYPES-S2-TWIN-BEFORE`
- `registry-installation-rid07-SUBJECTTYPES-S2-TWIN-AFTER`
- `registry-installation-rid07-DELEGATEDBY-S1-NEGATIVE-BEFORE`
- `registry-installation-rid07-DELEGATEDBY-S1-NEGATIVE-AFTER`
- `registry-installation-rid07-DELEGATEDBY-S1-TWIN-BEFORE`
- `registry-installation-rid07-DELEGATEDBY-S1-TWIN-AFTER`
- `registry-installation-rid07-DELEGATEDBY-S2-NEGATIVE-BEFORE`
- `registry-installation-rid07-DELEGATEDBY-S2-NEGATIVE-AFTER`
- `registry-installation-rid07-DELEGATEDBY-S2-TWIN-BEFORE`
- `registry-installation-rid07-DELEGATEDBY-S2-TWIN-AFTER`

## `cases/registry-installation-rid12.py` — 65 кейсов

> Публичное наблюдение закрытой формы, пределов осей, отсутствующей и пустой доверенности, а также перестановки осей.

- `registry-installation-rid12-UNKNOWN-FIELD-NEGATIVE-BEFORE`
- `registry-installation-rid12-UNKNOWN-FIELD-NEGATIVE-AFTER`
- `registry-installation-rid12-UNKNOWN-FIELD-TWIN-BEFORE`
- `registry-installation-rid12-UNKNOWN-FIELD-TWIN-AFTER`
- `registry-installation-rid12-EMPTY-ROLEIDS-NEGATIVE-BEFORE`
- `registry-installation-rid12-EMPTY-ROLEIDS-NEGATIVE-AFTER`
- `registry-installation-rid12-EMPTY-ROLEIDS-TWIN-BEFORE`
- `registry-installation-rid12-EMPTY-ROLEIDS-TWIN-AFTER`
- `registry-installation-rid12-DUPLICATE-ROLEIDS-NEGATIVE-BEFORE`
- `registry-installation-rid12-DUPLICATE-ROLEIDS-NEGATIVE-AFTER`
- `registry-installation-rid12-DUPLICATE-ROLEIDS-TWIN-BEFORE`
- `registry-installation-rid12-DUPLICATE-ROLEIDS-TWIN-AFTER`
- `registry-installation-rid12-EMPTY-TARGETTYPES-NEGATIVE-BEFORE`
- `registry-installation-rid12-EMPTY-TARGETTYPES-NEGATIVE-AFTER`
- `registry-installation-rid12-EMPTY-TARGETTYPES-TWIN-BEFORE`
- `registry-installation-rid12-EMPTY-TARGETTYPES-TWIN-AFTER`
- `registry-installation-rid12-DUPLICATE-TARGETTYPES-NEGATIVE-BEFORE`
- `registry-installation-rid12-DUPLICATE-TARGETTYPES-NEGATIVE-AFTER`
- `registry-installation-rid12-DUPLICATE-TARGETTYPES-TWIN-BEFORE`
- `registry-installation-rid12-DUPLICATE-TARGETTYPES-TWIN-AFTER`
- `registry-installation-rid12-EMPTY-SUBJECTTYPES-NEGATIVE-BEFORE`
- `registry-installation-rid12-EMPTY-SUBJECTTYPES-NEGATIVE-AFTER`
- `registry-installation-rid12-EMPTY-SUBJECTTYPES-TWIN-BEFORE`
- `registry-installation-rid12-EMPTY-SUBJECTTYPES-TWIN-AFTER`
- `registry-installation-rid12-DUPLICATE-SUBJECTTYPES-NEGATIVE-BEFORE`
- `registry-installation-rid12-DUPLICATE-SUBJECTTYPES-NEGATIVE-AFTER`
- `registry-installation-rid12-DUPLICATE-SUBJECTTYPES-TWIN-BEFORE`
- `registry-installation-rid12-DUPLICATE-SUBJECTTYPES-TWIN-AFTER`
- `registry-installation-rid12-ROLES17-NEGATIVE-BEFORE`
- `registry-installation-rid12-ROLES17-NEGATIVE-AFTER`
- `registry-installation-rid12-ROLES17-TWIN-BEFORE`
- `registry-installation-rid12-ROLES17-TWIN-AFTER`
- `registry-installation-rid12-TYPES17-NEGATIVE-BEFORE`
- `registry-installation-rid12-TYPES17-NEGATIVE-AFTER`
- `registry-installation-rid12-TYPES17-TWIN-BEFORE`
- `registry-installation-rid12-TYPES17-TWIN-AFTER`
- `registry-installation-rid12-SUBJECTS5-NEGATIVE-BEFORE`
- `registry-installation-rid12-SUBJECTS5-NEGATIVE-AFTER`
- `registry-installation-rid12-SUBJECTS5-TWIN-BEFORE`
- `registry-installation-rid12-SUBJECTS5-TWIN-AFTER`
- `registry-installation-rid12-SUBJECT-UNSPECIFIED-NEGATIVE-BEFORE`
- `registry-installation-rid12-SUBJECT-UNSPECIFIED-NEGATIVE-AFTER`
- `registry-installation-rid12-SUBJECT-UNSPECIFIED-TWIN-BEFORE`
- `registry-installation-rid12-SUBJECT-UNSPECIFIED-TWIN-AFTER`
- `registry-installation-rid12-SUBJECT-UNKNOWN-NEGATIVE-BEFORE`
- `registry-installation-rid12-SUBJECT-UNKNOWN-NEGATIVE-AFTER`
- `registry-installation-rid12-SUBJECT-UNKNOWN-TWIN-BEFORE`
- `registry-installation-rid12-SUBJECT-UNKNOWN-TWIN-AFTER`
- `registry-installation-rid12-IAM-ROLE-NEGATIVE-BEFORE`
- `registry-installation-rid12-IAM-ROLE-NEGATIVE-AFTER`
- `registry-installation-rid12-IAM-ROLE-TWIN-BEFORE`
- `registry-installation-rid12-IAM-ROLE-TWIN-AFTER`
- `registry-installation-rid12-IAM-TYPE-NEGATIVE-BEFORE`
- `registry-installation-rid12-IAM-TYPE-NEGATIVE-AFTER`
- `registry-installation-rid12-IAM-TYPE-TWIN-BEFORE`
- `registry-installation-rid12-IAM-TYPE-TWIN-AFTER`
- `registry-installation-rid12-IAM-MODULE-NEGATIVE-BEFORE`
- `registry-installation-rid12-IAM-MODULE-NEGATIVE-AFTER`
- `registry-installation-rid12-IAM-MODULE-TWIN-BEFORE`
- `registry-installation-rid12-IAM-MODULE-TWIN-AFTER`
- `registry-installation-rid12-ABSENT-NO-GD-BEFORE`
- `registry-installation-rid12-ABSENT-NO-GD-AFTER`
- `registry-installation-rid12-EMPTY-NO-GD-BEFORE`
- `registry-installation-rid12-EMPTY-NO-GD-AFTER`
- `registry-installation-rid12-ROLES17-TWIN-AFTER-REORDER`

## `cases/registry-installation-rid01.py` — 8 кейсов

> Публичные последствия чистой установки, точных личностей, обновления токена и отказа с истёкшим ключом.

- `registry-installation-rid01-CLEAN-BEFORE`
- `registry-installation-rid01-CLEAN-INSTALLED`
- `registry-installation-rid01-S1-EXACT-IDENTITIES`
- `registry-installation-rid01-RENEWAL-BEFORE`
- `registry-installation-rid01-EXPIRED-ACCESS-TOKEN`
- `registry-installation-rid01-RENEWAL-AFTER`
- `registry-installation-rid01-EXPIRED-KEY-REFUSAL`
- `registry-installation-rid01-VALID-KEY-TWIN`

## `cases/registry-installation-rid03.py` — 44 кейса

> Выдача через установленную доверенность: реальные ACT и независимые VERIFY в S1/S2, отказы вне осей и разрешённые близнецы.

- `registry-installation-rid03-S1-GRANT-ACT`
- `registry-installation-rid03-S1-GRANT-VERIFY`
- `registry-installation-rid03-S1-ROLE-DENIED-ACT`
- `registry-installation-rid03-S1-ROLE-DENIED-VERIFY`
- `registry-installation-rid03-S1-ROLE-TWIN-ACT`
- `registry-installation-rid03-S1-ROLE-TWIN-VERIFY`
- `registry-installation-rid03-S1-TARGET-DENIED-ACT`
- `registry-installation-rid03-S1-TARGET-DENIED-VERIFY`
- `registry-installation-rid03-S1-TARGET-TWIN-ACT`
- `registry-installation-rid03-S1-TARGET-TWIN-VERIFY`
- `registry-installation-rid03-S1-SUBJECT-DENIED-ACT`
- `registry-installation-rid03-S1-SUBJECT-DENIED-VERIFY`
- `registry-installation-rid03-S1-SUBJECT-TWIN-ACT`
- `registry-installation-rid03-S1-SUBJECT-TWIN-VERIFY`
- `registry-installation-rid03-S1-ISSUER-GD-DENIED-ACT`
- `registry-installation-rid03-S1-ISSUER-GD-DENIED-VERIFY`
- `registry-installation-rid03-S1-CREATOR-GD-TWIN-ACT`
- `registry-installation-rid03-S1-CREATOR-GD-TWIN-VERIFY`
- `registry-installation-rid03-S1-AUTHENTICATED-DENIED-ACT`
- `registry-installation-rid03-S1-AUTHENTICATED-DENIED-VERIFY`
- `registry-installation-rid03-S1-ANONYMOUS-TWIN-ACT`
- `registry-installation-rid03-S1-ANONYMOUS-TWIN-VERIFY`
- `registry-installation-rid03-S2-GRANT-ACT`
- `registry-installation-rid03-S2-GRANT-VERIFY`
- `registry-installation-rid03-S2-ROLE-DENIED-ACT`
- `registry-installation-rid03-S2-ROLE-DENIED-VERIFY`
- `registry-installation-rid03-S2-ROLE-TWIN-ACT`
- `registry-installation-rid03-S2-ROLE-TWIN-VERIFY`
- `registry-installation-rid03-S2-TARGET-DENIED-ACT`
- `registry-installation-rid03-S2-TARGET-DENIED-VERIFY`
- `registry-installation-rid03-S2-TARGET-TWIN-ACT`
- `registry-installation-rid03-S2-TARGET-TWIN-VERIFY`
- `registry-installation-rid03-S2-SUBJECT-DENIED-ACT`
- `registry-installation-rid03-S2-SUBJECT-DENIED-VERIFY`
- `registry-installation-rid03-S2-SUBJECT-TWIN-ACT`
- `registry-installation-rid03-S2-SUBJECT-TWIN-VERIFY`
- `registry-installation-rid03-S2-ISSUER-GD-DENIED-ACT`
- `registry-installation-rid03-S2-ISSUER-GD-DENIED-VERIFY`
- `registry-installation-rid03-S2-CREATOR-GD-TWIN-ACT`
- `registry-installation-rid03-S2-CREATOR-GD-TWIN-VERIFY`
- `registry-installation-rid03-S2-AUTHENTICATED-DENIED-ACT`
- `registry-installation-rid03-S2-AUTHENTICATED-DENIED-VERIFY`
- `registry-installation-rid03-S2-ANONYMOUS-TWIN-ACT`
- `registry-installation-rid03-S2-ANONYMOUS-TWIN-VERIFY`

## `cases/registry-installation-rid04.py` — 14 кейсов

> Materialized creator retirement, real I refusal, O-only full census, explicit O recovery and same public request twin. Native fullserve/admin boundaries are integration-only.

- `registry-installation-rid04-S1-BEFORE-RETIREMENT`
- `registry-installation-rid04-S1-RETIRED-DENIED-ACT`
- `registry-installation-rid04-S1-RETIRED-DENIED-VERIFY`
- `registry-installation-rid04-S1-REFUSED-APPLY-SNAPSHOT`
- `registry-installation-rid04-S1-RESTORED-GRANT-ACT`
- `registry-installation-rid04-S1-RESTORED-GRANT-VERIFY`
- `registry-installation-rid04-S1-RESTORED-REAPPLY`
- `registry-installation-rid04-S2-BEFORE-RETIREMENT`
- `registry-installation-rid04-S2-RETIRED-DENIED-ACT`
- `registry-installation-rid04-S2-RETIRED-DENIED-VERIFY`
- `registry-installation-rid04-S2-REFUSED-APPLY-SNAPSHOT`
- `registry-installation-rid04-S2-RESTORED-GRANT-ACT`
- `registry-installation-rid04-S2-RESTORED-GRANT-VERIFY`
- `registry-installation-rid04-S2-RESTORED-REAPPLY`

## `cases/registry-installation-rid05.py` — 30 кейсов

> OriginalC deletion, distinct nativeC2, oldcredential401, active-referenceDeleteguard/revoke-only twin and explicit recovery. Startup/admin remainnativeintegration boundaries.

- `registry-installation-rid05-S1-KEYS-AND-REFERENCES-CLEAN`
- `registry-installation-rid05-S1-DELETED-C-SNAPSHOT`
- `registry-installation-rid05-S1-OLD-C-TOKEN-REFUSED`
- `registry-installation-rid05-S1-DELETED-C-GRANT-ACT`
- `registry-installation-rid05-S1-DELETED-C-GRANT-VERIFY`
- `registry-installation-rid05-S1-SAME-NAME-C2-SNAPSHOT`
- `registry-installation-rid05-S1-C2-NO-REVIVAL-ACT`
- `registry-installation-rid05-S1-C2-NO-REVIVAL-VERIFY`
- `registry-installation-rid05-S1-ACTIVE-DELEGATE-DELETE-ACT`
- `registry-installation-rid05-S1-ACTIVE-DELEGATE-DELETE-VERIFY`
- `registry-installation-rid05-S1-REVOKE-ONLY-DELETE-TWIN-ACT`
- `registry-installation-rid05-S1-REVOKE-ONLY-DELETE-TWIN-VERIFY`
- `registry-installation-rid05-S1-EXPLICIT-C2-RECOVERY-ACT`
- `registry-installation-rid05-S1-EXPLICIT-C2-RECOVERY-VERIFY`
- `registry-installation-rid05-S1-RECOVERY-REAPPLY`
- `registry-installation-rid05-S2-KEYS-AND-REFERENCES-CLEAN`
- `registry-installation-rid05-S2-DELETED-C-SNAPSHOT`
- `registry-installation-rid05-S2-OLD-C-TOKEN-REFUSED`
- `registry-installation-rid05-S2-DELETED-C-GRANT-ACT`
- `registry-installation-rid05-S2-DELETED-C-GRANT-VERIFY`
- `registry-installation-rid05-S2-SAME-NAME-C2-SNAPSHOT`
- `registry-installation-rid05-S2-C2-NO-REVIVAL-ACT`
- `registry-installation-rid05-S2-C2-NO-REVIVAL-VERIFY`
- `registry-installation-rid05-S2-ACTIVE-DELEGATE-DELETE-ACT`
- `registry-installation-rid05-S2-ACTIVE-DELEGATE-DELETE-VERIFY`
- `registry-installation-rid05-S2-REVOKE-ONLY-DELETE-TWIN-ACT`
- `registry-installation-rid05-S2-REVOKE-ONLY-DELETE-TWIN-VERIFY`
- `registry-installation-rid05-S2-EXPLICIT-C2-RECOVERY-ACT`
- `registry-installation-rid05-S2-EXPLICIT-C2-RECOVERY-VERIFY`
- `registry-installation-rid05-S2-RECOVERY-REAPPLY`

## `cases/registry-installation-rid06.py` — 30 кейсов

- `registry-installation-rid06-S1-BEFORE-REVOKE`
- `registry-installation-rid06-S1-REVOKE-ACT`
- `registry-installation-rid06-S1-AFTER-REVOKE`
- `registry-installation-rid06-S1-SEQUENTIAL-BEFORE-REVOKE`
- `registry-installation-rid06-S1-SEQUENTIAL-AFTER-OVERLAP`
- `registry-installation-rid06-S1-AFTER-SEQUENTIAL-REFUSAL`
- `registry-installation-rid06-S1-NO-REVOKE-BEFORE`
- `registry-installation-rid06-S1-NO-REVOKE-TWIN`
- `registry-installation-rid06-S1-RECOVERY-BEFORE-REVOKE`
- `registry-installation-rid06-S1-RECOVERY-AFTER-REVOKE`
- `registry-installation-rid06-S1-EXPLICIT-CREATE-ACT`
- `registry-installation-rid06-S1-EXPLICIT-CREATE-VERIFY`
- `registry-installation-rid06-S1-RECOVERY-REAPPLY`
- `registry-installation-rid06-S1-EXPLICIT-RECOVERY-ACT`
- `registry-installation-rid06-S1-EXPLICIT-RECOVERY-VERIFY`
- `registry-installation-rid06-S2-BEFORE-REVOKE`
- `registry-installation-rid06-S2-REVOKE-ACT`
- `registry-installation-rid06-S2-AFTER-REVOKE`
- `registry-installation-rid06-S2-SEQUENTIAL-BEFORE-REVOKE`
- `registry-installation-rid06-S2-SEQUENTIAL-AFTER-OVERLAP`
- `registry-installation-rid06-S2-AFTER-SEQUENTIAL-REFUSAL`
- `registry-installation-rid06-S2-NO-REVOKE-BEFORE`
- `registry-installation-rid06-S2-NO-REVOKE-TWIN`
- `registry-installation-rid06-S2-RECOVERY-BEFORE-REVOKE`
- `registry-installation-rid06-S2-RECOVERY-AFTER-REVOKE`
- `registry-installation-rid06-S2-EXPLICIT-CREATE-ACT`
- `registry-installation-rid06-S2-EXPLICIT-CREATE-VERIFY`
- `registry-installation-rid06-S2-RECOVERY-REAPPLY`
- `registry-installation-rid06-S2-EXPLICIT-RECOVERY-ACT`
- `registry-installation-rid06-S2-EXPLICIT-RECOVERY-VERIFY`

## `cases/registry-installation-rid11.py` — 128 кейсов

Same 62 native RID11 worlds; 124 BEFORE/AFTER + 4 same-C-live checkpoints. Startup/fault evidence remains integration-only. Only 12 literal negative AFTER phases request normal shared issuance; all other requests use the owned public front.

- `registry-installation-rid11-CREDENTIAL-MISSING-S1-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-CREDENTIAL-MISSING-S1-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-CREDENTIAL-MISSING-S1-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-CREDENTIAL-MISSING-S1-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-CREDENTIAL-MISSING-S1-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-CREDENTIAL-MISSING-S1-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-CREDENTIAL-MISSING-S1-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-CREDENTIAL-MISSING-S1-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-CREDENTIAL-MISSING-S2-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-CREDENTIAL-MISSING-S2-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-CREDENTIAL-MISSING-S2-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-CREDENTIAL-MISSING-S2-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-CREDENTIAL-MISSING-S2-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-CREDENTIAL-MISSING-S2-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-CREDENTIAL-MISSING-S2-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-CREDENTIAL-MISSING-S2-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-DELETED-CREATOR-S1-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-DELETED-CREATOR-S1-ABSENT-NEGATIVE-KEY-REVOKED-C-LIVE`
- `registry-installation-rid11-DELETED-CREATOR-S1-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-DELETED-CREATOR-S1-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-DELETED-CREATOR-S1-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-DELETED-CREATOR-S1-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-DELETED-CREATOR-S1-ACTIVE-NEGATIVE-KEY-REVOKED-C-LIVE`
- `registry-installation-rid11-DELETED-CREATOR-S1-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-DELETED-CREATOR-S1-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-DELETED-CREATOR-S1-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-DELETED-CREATOR-S2-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-DELETED-CREATOR-S2-ABSENT-NEGATIVE-KEY-REVOKED-C-LIVE`
- `registry-installation-rid11-DELETED-CREATOR-S2-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-DELETED-CREATOR-S2-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-DELETED-CREATOR-S2-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-DELETED-CREATOR-S2-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-DELETED-CREATOR-S2-ACTIVE-NEGATIVE-KEY-REVOKED-C-LIVE`
- `registry-installation-rid11-DELETED-CREATOR-S2-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-DELETED-CREATOR-S2-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-DELETED-CREATOR-S2-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-REVOKED-KEY-S1-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-REVOKED-KEY-S1-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-REVOKED-KEY-S1-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-REVOKED-KEY-S1-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-REVOKED-KEY-S1-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-REVOKED-KEY-S1-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-REVOKED-KEY-S1-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-REVOKED-KEY-S1-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-REVOKED-KEY-S2-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-REVOKED-KEY-S2-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-REVOKED-KEY-S2-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-REVOKED-KEY-S2-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-REVOKED-KEY-S2-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-REVOKED-KEY-S2-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-REVOKED-KEY-S2-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-REVOKED-KEY-S2-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-BAD-SIGNATURE-S1-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-BAD-SIGNATURE-S1-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-BAD-SIGNATURE-S1-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-BAD-SIGNATURE-S1-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-BAD-SIGNATURE-S1-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-BAD-SIGNATURE-S1-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-BAD-SIGNATURE-S1-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-BAD-SIGNATURE-S1-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-BAD-SIGNATURE-S2-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-BAD-SIGNATURE-S2-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-BAD-SIGNATURE-S2-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-BAD-SIGNATURE-S2-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-BAD-SIGNATURE-S2-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-BAD-SIGNATURE-S2-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-BAD-SIGNATURE-S2-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-BAD-SIGNATURE-S2-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-AUTHORITY-S1-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-AUTHORITY-S1-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-AUTHORITY-S1-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-AUTHORITY-S1-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-AUTHORITY-S1-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-AUTHORITY-S1-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-AUTHORITY-S1-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-AUTHORITY-S1-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-AUTHORITY-S2-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-AUTHORITY-S2-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-AUTHORITY-S2-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-AUTHORITY-S2-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-AUTHORITY-S2-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-AUTHORITY-S2-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-AUTHORITY-S2-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-AUTHORITY-S2-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-BACKEND-S1-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-BACKEND-S1-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-BACKEND-S1-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-BACKEND-S1-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-BACKEND-S1-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-BACKEND-S1-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-BACKEND-S1-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-BACKEND-S1-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-BACKEND-S2-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-BACKEND-S2-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-BACKEND-S2-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-BACKEND-S2-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-BACKEND-S2-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-BACKEND-S2-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-BACKEND-S2-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-BACKEND-S2-ACTIVE-TWIN-AFTER`
- `registry-installation-rid11-ACCOUNT-S1-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-ACCOUNT-S1-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-ACCOUNT-S1-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-ACCOUNT-S1-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-CENSUS-S2-ABSENT-NEGATIVE-BEFORE`
- `registry-installation-rid11-CENSUS-S2-ABSENT-NEGATIVE-AFTER`
- `registry-installation-rid11-CENSUS-S2-ABSENT-TWIN-BEFORE`
- `registry-installation-rid11-CENSUS-S2-ABSENT-TWIN-AFTER`
- `registry-installation-rid11-CENSUS-S2-ACTIVE-NEGATIVE-BEFORE`
- `registry-installation-rid11-CENSUS-S2-ACTIVE-NEGATIVE-AFTER`
- `registry-installation-rid11-CENSUS-S2-ACTIVE-TWIN-BEFORE`
- `registry-installation-rid11-CENSUS-S2-ACTIVE-TWIN-AFTER`

## `cases/owned/iam-published-full-positive.py` — 1 кейс

- `IAM-PUBLISHED-FULL-POSITIVE`
