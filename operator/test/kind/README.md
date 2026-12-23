# Платформа для проверки Kaname Operator в Kind

Каждое задание CI создаёт свой Kind-кластер и работает через отдельный kubeconfig. Скрипт ожидает установленный Kind v0.33.0, `kubectl` с Kustomize, Docker, Helm и OpenSSL. В `ha` у стенда три worker-узла, в `standard` два. Образ ноды Kubernetes 1.35.8 закреплён по digest.

```bash
kind_dir=$(mktemp -d)
cluster=kaname-operator-local
config="$kind_dir/kubeconfig"

operator/test/kind/platform.sh create "$cluster" "$config" standard
operator/test/kind/platform.sh install "$cluster" "$config"

# После проверок удалите кластер с теми же координатами.
operator/test/kind/platform.sh delete "$cluster" "$config"
```

Для внешнего PostgreSQL добавьте `without-cnpg`, для OpenBao и обоих CSI-драйверов добавьте также `with-csi`. Для CNPG с управляемой PKI выберите `with-cert-csi`. Для изолированного CNPG без зависимостей от cert-manager, trust-manager и OpenBao используйте `cnpg-only`. Установку Kaname, образы, профиль БД и проверку API запускает задание профиля. [Критерии приёмки](../../DEFINITION-OF-DONE.md).

## Сквозное задание продукта

`Kaname Operator e2e` один раз собирает образ Kaname и образ оператора из точной ревизии checkout, сохраняет их идентификаторы и загружает те же образы в каждый отдельный Kind-кластер. После применения манифестов оператора `product.sh` создаёт `KanameInstallation` и дожидается текущего поколения `Ready`. В каждом Pod скрипт проверяет порядок `install-launcher` → `db-check` → `initialize-db` → `kaname`, код выхода `0` обоих init-контейнеров БД, готовность приложения и ревизию образа. `db-check` выполняет подключение к PostgreSQL от имени runtime. После установки скрипт проверяет отсутствие Kubernetes Jobs у `KanameInstallation`. [Workflow](../../../.github/workflows/kaname-operator-e2e.yml)

| Ячейка CI | Первоначальный выпуск и доставка | Проверки на том же кластере после продуктовых тестов |
| --- | --- | --- |
| `cnpg` | Один экземпляр CNPG. Оператор создаёт в cert-manager самоподписанный Issuer, корневой Certificate, CA Issuer и 11 листьев в Secret. До применения ресурса нет Issuer в пространстве установки и нет ClusterIssuer. | Обновление по `renewBefore`, переход слушателя входа на InternalCA и обратно. Все девять ролей приложения переходят на CSI от созданного Issuer, затем возвращаются на Secret. Сертификаты PostgreSQL остаются в Secret. |
| `cnpg-ha` | Три экземпляра CNPG. Установка без CRD cert-manager и trust-manager. Оператор создаёт собственный CA, девять сертификатов Kaname и два сертификата PostgreSQL. | Автоматическая ротация по `renewBefore` с проверкой нового сертификата на работающем слушателе. |
| `external` | Внешний PostgreSQL без CNPG API, раздельные учётные данные в Secret. Два независимых CA через пользовательские Issuer и ClusterIssuer в одном ресурсе. | Шесть отказов на неверных сертификатах, переход всех девяти ролей на готовые Secret, удаление прежних Certificate и их Secret. После удаления установки проверяются UID обоих поставленных пользователем издателей и неизменность Secret. |
| `external-csi` | Внешний PostgreSQL, девять CSI-томов от ClusterIssuer. Ключи приложения, runtime и migrator приходят из OpenBao через Secrets Store CSI. Role writer использует Secret. | На обоих Pod проверяются отдельные пары ключей клиента и сервера, автоматическое обновление смонтированных сертификатов, перезапуск приложения и повторный mTLS без повторного запуска init-контейнеров. |

Задание сборки и четыре ячейки матрицы используют одну ревизию. Профиль TLS формируется в [tls-profile.jq](tls-profile.jq). Команда `product.sh test` после успешного прогона Newman вызывает проверки TLS в том же задании с той же тестовой идентичностью шлюза. Для отдельного запуска на подготовленной установке доступна команда `product.sh tls`. В профиле `external` проверка сохранности ресурсов завершает сценарий удалением тестовой установки. Проверки сравнивают открытые сертификаты и метаданные. Ключи и ответы с токенами в отчёт не записываются.

Доверие приложения и шлюза задаёт Secret `kaname-trust-bundle`. В CNPG-профилях отдельный тестовый CA подписывает только SMTP и две идентичности шлюза. Внешние профили получают корень стенда из trust-manager. Для внутреннего CA и cert-manager с Secret проверка сдвигает окно `renewBefore` относительно фактического срока действия листа входа, дожидается смены серийного номера и сверяет его с ответом сервера. Для CSI проверка задаёт срок в час и обновление за 57 минут до истечения. Сертификаты в тестах ротируются штатными механизмами без принудительного удаления Secret.

CI проверяет, что `db-check` читает инструменты запуска, учётные данные runtime и CA, а результат записывает в `emptyDir` в памяти, который `initialize-db` монтирует для чтения. Том `migration-database` доступен для чтения только контейнеру `initialize-db`, который также читает `role-writer`. При генерации ключей `initialize-db` получает только файл `ready` из Secret `kaname-authn`. Контейнер `kaname` читает тома `database` и `role-writer`. В сценарии `external-csi` один ServiceAccount Pod использует три отдельные роли OpenBao, каждая разрешает чтение своего пути, а Pod запускается с отключённым автоматическим монтированием токена ServiceAccount.

В профиле `external` скрипт временно направляет Service тестового PostgreSQL на закрытый порт. Он проверяет, что текущее поколение сообщает `DatabaseReady=False` с причиной `DatabaseCheckFailed`, миграции и приложение не запускаются, Secret с ключами и Jobs установки отсутствуют. Затем скрипт возвращает `targetPort` на 5432 и проверяет штатный запуск без изменения `KanameInstallation`.

В каждой ячейке выполняются регистрация, проверка SMTP-кода, вход и чтение текущей сессии через HTTPS-край с проверкой TLS и mTLS до Kaname. Публичная проба проверяет отказ `Account.Get` без удостоверения и отсутствие маршрута к `/readyz`. Ячейка `cnpg` дополнительно проверяет восстановление Service, рестарт контроллера, rollout с пользовательским `spec.image` и удаление устаревшего PDB с сохранением UID PostgreSQL и ключей. Во время rollout скрипт проверяет отсутствие Jobs установки, а в новых Pod проверяет завершение обоих init-контейнеров БД из выбранного образа. Положительный публичный `Account.Get` обычного владельца и одноразовый допуск с WebAuthn остаются открытыми пунктами DoD.

`product-folders.py` запускает 25 выбранных кейсов пяти существующих коллекций Newman на тех же подах Kaname. Кейсы покрывают вход и выход, смену пароля с возвратом исходного, восстановление с повторным предъявлением использованного кода и отзывом сессий, настройку TOTP и повтор кода, регистрацию и подтверждение адреса. CI проверяет отчёт каждого запрошенного кейса, ответы на его запросы и выполненные assertions. Прогон собирает итоги всех пяти коллекций, а опубликованный JSON проходит штатную очистку. Кейсы со специальными состояниями passwordless и заранее установленными форматами verifier, отказами почтовой инфраструктуры, перенастроенными лимитами и OAuth-клиентами используют расширенные фикстуры в отдельных сценариях.

Вручную матрица запускается из `e2e-newman` с входом `operator_only=true`.

Проверка обновления в ячейке `cnpg` также меняет источник TLS для метрик и проверяет удаление устаревших Certificate и выпущенного Secret. Предоставленный тестом Secret остаётся доступен после возврата к выдаче через cert-manager.

| Компонент | Версия и исходный артефакт |
| --- | --- |
| Kind и Kubernetes | [Kind v0.33.0, Kubernetes 1.35.8](https://github.com/kubernetes-sigs/kind/releases/tag/v0.33.0) |
| CloudNativePG Operator | [v1.31.0, манифест релиза](https://github.com/cloudnative-pg/cloudnative-pg/releases/tag/v1.31.0) |
| KubeBao OpenBao Operator и OpenBao | [0.7.1, многопользовательский манифест, OpenBao 2.7.4](https://docs.kubebao.org/docs/get-started/install/) |
| cert-manager | [v1.22.0, манифест релиза](https://github.com/cert-manager/cert-manager/releases/tag/v1.22.0) |
| trust-manager | [v0.25.0, upstream OCI chart](https://github.com/cert-manager/trust-manager/releases/tag/v0.25.0) |
| cert-manager CSI | [v0.16.0, upstream OCI chart](https://github.com/cert-manager/csi-driver/releases/tag/v0.16.0) |
| Secrets Store CSI и OpenBao provider | [Secrets Store CSI v1.6.0](https://github.com/kubernetes-sigs/secrets-store-csi-driver/releases/tag/v1.6.0), [OpenBao CSI provider v2.0.3](https://github.com/openbao/openbao-csi-provider/releases/tag/v2.0.3) |

Helm рендерит upstream-ресурсы trust-manager и драйверов, опубликованные в формате чарта. Kubernetes применяет этот вывод через `kubectl apply`. Манифесты оператора Kaname устанавливаются отдельно.

В профилях с внешним PostgreSQL `ClusterIssuer/kaname-kind-ca` выпускает листья тестовой PKI. Trust-manager распространяет публичный корневой сертификат в `ConfigMap/kaname-kind-ca`, ключ `ca.crt`, только в пространства имён с меткой `kaname.cloud/kind-trust=enabled`. В пространстве `openbao-ci` штатные `OpenBaoTenant` и `OpenBaoCluster` создают тестовый OpenBao с TLS, одноразовым self-init и короткоживущей привязкой JWT к ServiceAccount. Профиль OpenBao `Development` и корень Kind предназначены для одноразового CI-кластера.

В CSI-сценарии проба получает отдельный TLS-лист через `csi.cert-manager.io`, тестовое значение OpenBao через `secrets-store.csi.k8s.io` и публичную цепочку через trust-manager. OpenBao provider получает Pod-bound токен от драйвера с аудиторией `openbao-kaname-csi` и доверяет опубликованному CA OpenBao. Проверка самого Kaname с CSI источниками выполняется заданием приложения.
