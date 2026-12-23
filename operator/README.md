# Kaname Installation Operator

`KanameInstallation` управляет самостоятельным экземпляром Kaname. Контроллер создаёт Kubernetes-ресурсы через API, готовит PostgreSQL, применяет схему отдельным Job и дожидается готовности реплик. В его состав входят Go-контроллер, CRD, манифесты Kustomize и образ оператора с launcher.

## Установка

Сборка релиза оператора передаёт `KANAME_RELEASE_IMAGE` и `KANAME_RELEASE_VERSION` как build args в `operator/Dockerfile`. Для проверки в Kind можно передать их в окружение Deployment. При использовании своего образа оператора укажите один и тот же образ в `containers[].image` и `OPERATOR_IMAGE`. Из этого образа workload Kaname копирует launcher.

```sh
kubectl apply -k operator/config
kubectl -n kaname rollout status deployment/kaname-installation-operator
kubectl -n kaname apply -f operator/examples/installation.yaml
kubectl -n kaname get kanameinstallation kaname-prod -o yaml
```

В [примере External](examples/installation.yaml) надо подставить разрешаемые DNS-имена, доступный SMTP, готовую БД, CA и ссылки на реальные издатели и источники учётных данных. [Пример CNPG](examples/cloudnativepg.yaml) дополнительно требует CloudNativePG с поддержкой `DatabaseRole`, хранилище для PostgreSQL и материал доверия шлюза. Для нескольких namespace используйте отдельные развёртывания контроллера и общую CRD.

## Контракт

- Релиз определяет версию Kaname и штатный образ. Для согласованной сборки можно указать `spec.image` с образом, который содержит `kaname` и `kaname-migrator`. Статус показывает версию релиза и фактический образ, сообщённый Kubernetes.
- Внешний PostgreSQL задаётся через `host`, `port`, имя БД и независимые ссылки на `username` и `password` для runtime, мигратора и role writer. Role writer выполняет ограниченные записи подсистемы полномочий Kaname. Источник каждой пары выбирается из Kubernetes Secret и существующего `SecretProviderClass` того же namespace. CNPG использует штатные `Cluster`, `DatabaseRole` и `Database`, сервис записи и Secret каждой роли. Host в `verify-full` должен совпадать с сертификатом writer.
- Существующие `SecretProviderClass` создаёт платформа. Для подключения данных Kaname используются файлы `jwks-keyring` и `second-factor-keyring`, для PostgreSQL — `username` и `password`. Для чистой базы доступна однократная генерация ключей обёртки. При восстановлении БД нужны прежние ключи.
- Ключ в `tls.certificates` задаёт назначение, SAN и имена управляемого сертификата и Secret. Поддерживаются собственный CA, существующий Secret, пользовательские `Issuer` и `ClusterIssuer`, выдача через управляемый CA cert-manager и выбор доставки через Secret или cert-manager CSI. Новый CNPG получает сертификаты PostgreSQL и репликации через Secret. Список `tls.trustBundles.secretRefs` собирается в один целевой Secret.
- Имена собственных ресурсов начинаются с имени `KanameInstallation`. Контроллер сверяет инвентарь и UID при удалении устаревших объектов. БД, PVC и ключи обёртки остаются доступны для восстановления независимо от удаления клейма.

## Проверки

[Definition of Done](DEFINITION-OF-DONE.md) содержит сценарии Kind, проверки продуктовых API и дополнительные критерии [Kaname #1200](https://github.com/PRO-Robotech/kaname/issues/1200). Требования #1200 по одноразовому первичному допуску с WebAuthn и связанные продуктовые сценарии учитываются отдельно по их фактическому покрытию.
