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

В профиле External добавьте `without-cnpg`, если проверяется запуск без API CNPG. В CSI-сценарии передайте `with-csi`. Флаги можно совмещать. Установку Kaname, образы, профиль БД и проверку API запускает задание профиля. [Критерии приёмки](../../DEFINITION-OF-DONE.md).

## Сквозное задание продукта

`Kaname Operator e2e` один раз собирает образ Kaname и образ оператора из точной ревизии checkout, сохраняет их идентификаторы и загружает те же образы в каждый отдельный Kind-кластер. После применения манифестов оператора `product.sh` создаёт `KanameInstallation` и дожидается текущего поколения `Ready`. В каждом Pod скрипт проверяет порядок `install-launcher` → `db-check` → `initialize-db` → `kaname`, код выхода `0` обоих init-контейнеров БД, готовность приложения и ревизию образа. `db-check` выполняет подключение к PostgreSQL от имени runtime. После установки скрипт проверяет отсутствие Kubernetes Jobs у `KanameInstallation`. [Workflow](../../../.github/workflows/kaname-operator-e2e.yml)

| Ячейка CI | База и источники материала |
| --- | --- |
| `cnpg` | Управляемый CNPG Cluster с одной инстанцией, листья в Secret от cert-manager. |
| `cnpg-ha` | Управляемый CNPG Cluster на трёх worker-узлах, листья в Secret от cert-manager. |
| `external` | Отдельный PostgreSQL по TLS без CNPG API, листья и раздельные пароли мигратора, runtime и writer из Secret. |
| `external-csi` | Отдельный PostgreSQL по TLS, листья из cert-manager CSI. Ключи приложения и реквизиты runtime и мигратора поступают из OpenBao через Secrets Store CSI. Role writer использует Secret. |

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

`ClusterIssuer/kaname-kind-ca` выпускает листья тестовой PKI. Trust-manager распространяет публичный корневой сертификат в `ConfigMap/kaname-kind-ca`, ключ `ca.crt`, только в пространства имён с меткой `kaname.cloud/kind-trust=enabled`. В пространстве `openbao-ci` штатные `OpenBaoTenant` и `OpenBaoCluster` создают тестовый OpenBao с TLS, одноразовым self-init и короткоживущей привязкой JWT к ServiceAccount. Профиль OpenBao `Development` и корень Kind предназначены для одноразового CI-кластера.

В CSI-сценарии проба получает отдельный TLS-лист через `csi.cert-manager.io`, тестовое значение OpenBao через `secrets-store.csi.k8s.io` и публичную цепочку через trust-manager. OpenBao provider получает Pod-bound токен от драйвера с аудиторией `openbao-kaname-csi` и доверяет опубликованному CA OpenBao. Проверка самого Kaname с CSI источниками выполняется заданием приложения.
