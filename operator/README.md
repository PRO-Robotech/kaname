# Kaname Installation Operator

`KanameInstallation` управляет самостоятельным экземпляром Kaname. Контроллер создаёт Kubernetes-ресурсы через API, проверяет PostgreSQL и дожидается готовности реплик Deployment. Схему и модель полномочий подготавливает init-контейнер каждой реплики перед запуском Kaname. В поставку входят Go-контроллер, CRD, манифесты Kustomize и образ оператора с launcher.

## Установка

Сборка релиза оператора передаёт `KANAME_RELEASE_IMAGE` и `KANAME_RELEASE_VERSION` как build args в `operator/Dockerfile`. Для проверки в Kind можно передать их в окружение Deployment. При использовании своего образа оператора укажите один и тот же образ в `containers[].image` и `OPERATOR_IMAGE`. Из этого образа workload Kaname копирует launcher.

```sh
kubectl apply -k operator/config
kubectl -n kaname rollout status deployment/kaname-installation-operator
kubectl -n kaname apply -f operator/examples/installation.yaml
kubectl -n kaname get kanameinstallation kaname-prod -o yaml
```

В [примере External](examples/installation.yaml) надо подставить разрешаемые DNS-имена, доступный SMTP, готовую БД, CA и ссылки на реальные издатели и источники учётных данных. [Пример CNPG](examples/cloudnativepg.yaml) дополнительно требует CloudNativePG с поддержкой `DatabaseRole`, хранилище для PostgreSQL и материал доверия шлюза. Новые кластеры CNPG по умолчанию используют закреплённый PostgreSQL 16. Для нескольких namespace используйте отдельные развёртывания контроллера и общую CRD.

## Контракт

- Релиз определяет версию Kaname и штатный образ. Для согласованной сборки можно указать `spec.image` с образом, который содержит `kaname` и `kaname-migrator`. Статус показывает версию релиза и фактический образ, сообщённый Kubernetes.
- Внешний PostgreSQL задаётся через `host`, `port`, имя БД и независимые ссылки на `username` и `password` для runtime, мигратора и role writer. Role writer выполняет ограниченные записи подсистемы полномочий Kaname. Источник каждой пары выбирается из Kubernetes Secret и существующего `SecretProviderClass` того же namespace. CNPG использует штатные `Cluster`, `DatabaseRole` и `Database`, сервис записи и Secret каждой роли. Host в `verify-full` должен совпадать с сертификатом writer.
- Мигратор владеет БД. Runtime и role writer имеют `CONNECT` и `TEMPORARY` для промежуточных данных, а предметные права на постоянные объекты устанавливает штатная подготовка Kaname.
- SPIFFE-идентичность шлюза входа в `access.trustedForwarderSANs` должна соответствовать короткому имени `api-gateway` по `access.serviceNameForm`. Например, для `iam-{service}` ServiceAccount шлюза называется `iam-api-gateway`.
- Один Job `<installation>-db-check` проверяет TLS, writer endpoint и подключение runtime. При изменении параметров контроллер дожидается удаления прежнего Job и его Pod перед повторной проверкой. Затем Deployment запускает в каждом Pod `initialize-db`. Он проверяет учётные данные мигратора и role writer, применяет миграции и выполняет штатную подготовку Kaname под PostgreSQL advisory lock для этой БД. Каждый Pod запускает Kaname после успешного завершения `initialize-db`.
- Учётные данные мигратора поступают из отдельного Kubernetes Secret или `SecretProviderClass`. Том мигратора монтируется только в `initialize-db`. Контейнер Kaname получает учётные данные runtime и role writer с отдельными полномочиями PostgreSQL. Init-контейнер и Kaname работают в одном Pod с общей ServiceAccount. Для CSI доступ к источникам задаётся для этой ServiceAccount, а доступ процесса к файлам определяется монтированиями контейнера.
- Существующие `SecretProviderClass` создаёт платформа. Для подключения данных Kaname используются файлы `jwks-keyring` и `second-factor-keyring`, для PostgreSQL — `username` и `password`. Для чистой базы доступна однократная генерация ключей обёртки. При восстановлении БД нужны прежние ключи.
- Ключ в `tls.certificates` задаёт назначение, SAN и имена управляемого сертификата и Secret. Поддерживаются собственный CA, существующий Secret, пользовательские `Issuer` и `ClusterIssuer`, выдача через управляемый CA cert-manager и выбор доставки через Secret или cert-manager CSI. Новый CNPG получает сертификаты PostgreSQL и репликации через Secret. Список `tls.trustBundles.secretRefs` собирается в один целевой Secret.
- Имена собственных ресурсов начинаются с имени `KanameInstallation`. Контроллер сверяет инвентарь и UID при удалении устаревших объектов, включая Job миграции от прежней версии оператора. БД, PVC и ключи обёртки остаются доступны для восстановления независимо от удаления клейма.
- При откате Deployment сохраняется применённое состояние PostgreSQL. Возврат к предыдущему образу требует его совместимости с текущей схемой и моделью полномочий. Если для возврата требуется восстановление БД, используйте соответствующую резервную копию и исходные ключи обёртки.

## Проверки

[Definition of Done](DEFINITION-OF-DONE.md) содержит сценарии Kind, проверки продуктовых API и дополнительные критерии [Kaname #1200](https://github.com/PRO-Robotech/kaname/issues/1200). Требования #1200 по одноразовому первичному допуску с WebAuthn и связанные продуктовые сценарии учитываются отдельно по их фактическому покрытию.
