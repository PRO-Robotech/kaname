# Kaname Installation Operator

`KanameInstallation` управляет самостоятельным экземпляром Kaname. Контроллер создаёт Kubernetes-ресурсы через API, проверяет PostgreSQL и дожидается готовности реплик Deployment. В каждой реплике два последовательных init-контейнера проверяют подключение к БД и подготавливают схему и модель полномочий. В поставку входят Go-контроллер, CRD, манифесты Kustomize и образ оператора с launcher.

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
- Подготовка каждого Pod идёт в порядке `install-launcher` → `db-check` → `initialize-db` → `kaname`. Оператор не создаёт Kubernetes Jobs. `db-check` проверяет TLS, доступность PostgreSQL для записи, имя базы и права runtime. Для CNPG он также сверяет имя роли с заданным в установке. Для runtime и role writer нужны отдельные прямые LOGIN с NOINHERIT, CONNECT и TEMPORARY без членства в других ролях и без постоянного DDL в public и kaname. Мигратору нужны TEMPORARY, CREATE в БД и права подготовки схемы и журнала Goose. После смены паролей в источнике и PostgreSQL измените `spec.restartToken`, чтобы новые Pod повторно проверили все три подключения. Проверенное имя роли передаётся мигратору через отдельный том `emptyDir` в памяти Pod. При ошибке kubelet повторяет `db-check`, а статус установки показывает `DatabaseReady=False` и причину `DatabaseCheckFailed`.
- После успешной проверки `initialize-db` проверяет подключения мигратора и role writer, применяет миграции и подготавливает Kaname под PostgreSQL advisory lock для этой БД. Оператор учитывает результаты обоих init-контейнеров каждой реплики текущей ревизии Deployment.
- Учётные данные мигратора поступают из отдельного Kubernetes Secret или `SecretProviderClass`. Том мигратора монтируется только в `initialize-db`. Контейнер Kaname получает учётные данные runtime и role writer с отдельными полномочиями PostgreSQL. Init-контейнеры и Kaname работают в одном Pod с общей ServiceAccount. Для CSI доступ к источникам задаётся для этой ServiceAccount, а доступ процесса к файлам определяется монтированиями контейнера.
- Существующие `SecretProviderClass` создаёт платформа. Для подключения данных Kaname используются файлы `jwks-keyring` и `second-factor-keyring`, для PostgreSQL — `username` и `password`. При автогенерации оператор создаёт Secret с ключами обёртки только после подтверждения от `db-check`, что в БД ещё нет схемы Kaname. До появления ключей `initialize-db` ждёт несекретный маркер `ready-<UID установки>` из этого Secret. Сами ключи монтируются только в Kaname. Если схема уже существует, для запуска нужны исходные ключи. Сгенерированные Secret прежних версий сохраняются без изменений.
- Ключ в `tls.certificates` задаёт назначение, SAN и имена управляемого сертификата и Secret. Поддерживаются собственный CA, существующий Secret, пользовательские `Issuer` и `ClusterIssuer`, выдача через управляемый CA cert-manager и выбор доставки через Secret или cert-manager CSI. Новый CNPG получает сертификаты PostgreSQL и репликации через Secret. Список `tls.trustBundles.secretRefs` собирается в один целевой Secret. При смене источника между InternalCA и cert-manager занятый прежним издателем Secret остаётся доступным до завершения rollout. Для нового листа оператор при необходимости выбирает суффикс `-internal-tls` или `-cert-manager-tls`. Удерживаемые корни разных режимов требуют разных логических имён.
- Имена собственных ресурсов начинаются с имени `KanameInstallation`. Контроллер сверяет инвентарь и UID при удалении устаревших объектов, включая прежние Jobs проверки БД и миграции. Проверку можно удалить сразу. Завершения уже начатой миграции контроллер дожидается перед обновлением Deployment. БД, PVC и ключи обёртки остаются доступны для восстановления независимо от удаления клейма.
- При откате Deployment сохраняется применённое состояние PostgreSQL. Возврат к предыдущему образу требует его совместимости с текущей схемой и моделью полномочий. Если для возврата требуется восстановление БД, используйте соответствующую резервную копию и исходные ключи обёртки.

## Проверки

[Definition of Done](DEFINITION-OF-DONE.md) содержит сценарии Kind, проверки продуктовых API и дополнительные критерии [Kaname #1200](https://github.com/PRO-Robotech/kaname/issues/1200). Требования #1200 по одноразовому первичному допуску с WebAuthn и связанные продуктовые сценарии учитываются отдельно по их фактическому покрытию.
