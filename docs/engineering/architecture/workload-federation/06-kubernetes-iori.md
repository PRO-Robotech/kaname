<!-- Copyright (c) PRO-Robotech; SPDX-License-Identifier: AGPL-3.0-or-later -->

# Р4. Федерация рабочих нагрузок Kubernetes и Iori

[Оглавление](README.md) · [Эпик kacho#3364](https://github.com/PRO-Robotech/kacho/issues/3364) · [Задача iori#2](https://github.com/PRO-Robotech/iori/issues/2)

**Статус — предложение к реализации.** Контракты профилей, подтверждение регистрации и примеры ниже требуют приёмки на целевой установке.

Доверенного издателя кластера регистрирует владелец аккаунта или `super_admin` через `Account.Update` с предусмотренным Р4 подтверждением личности и ACR2.
Уполномоченный администратор существующего сервисного аккаунта Kaname выдаёт ссылочное удостоверение `FEDERATED` через `SAKey.Issue` после действующей проверки Grant.
Обмен даёт токен этого SA с согласованным адресатом. `Check`, группы и `AccessBinding` применяют его действующие права. [Команды аккаунта](https://github.com/PRO-Robotech/kaname/blob/6d22ecaf74f0ac15e9ccb46d7b92f0a8dd8f95f7/proto/kaname/cloud/iam/v1/account_service.proto#L90-L103) · [Выдача удостоверения](https://github.com/PRO-Robotech/kaname/blob/6d22ecaf74f0ac15e9ccb46d7b92f0a8dd8f95f7/proto/kaname/cloud/iam/v1/sa_key_service.proto#L50-L112)

## Обычный Kubernetes

1. Владелец аккаунта указывает точный `iss` API-сервера и утверждает источник публичных ключей кластера. Для недоступного по OIDC внутреннего кластера управляющий контур может передавать доверенные наборы ключей через `MANAGED_PUSH`.
2. Kaname выдаёт `providerId`, `policyVersion`, `policyDigest` и уникальный `assertionAudience`.
   При выдаче ссылки оператор передаёт `providerId`, версию и отпечаток политики, точный `sub` и разрешённый сервис в `audience` удостоверения.
3. Kubelet монтирует короткоживущий токен ServiceAccount с единственным `aud`, равным `assertionAudience`.
   Клиент передаёт JWT в `subject_token` на `POST /iam/v1/token` по RFC 8693 и запрашивает целевой сервис в `audience` формы.
   Kaname выбирает провайдера по подписанному адресу и целевой SA по `(providerId, sub)`. [Проекция ServiceAccount token](https://kubernetes.io/docs/concepts/storage/projected-volumes/#serviceaccounttoken) · [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html#section-2)

### Минимальный PodSpec

Для namespace `payments` заранее созданы `ServiceAccount/backend` и ссылка `system:serviceaccount:payments:backend` на SA `payments-reader` в Kaname.
Внешний JWT предназначен для `wip-example-17`. Результат обмена имеет аудиторию `https://access.example.invalid`.

```yaml
spec:
  serviceAccountName: backend
  automountServiceAccountToken: false
  containers:
    - name: app
      image: registry.example.invalid/payments/backend:1
      volumeMounts:
        - name: kaname-identity
          mountPath: /var/run/kaname
          readOnly: true
  volumes:
    - name: kaname-identity
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: https://iam.example.invalid/workload-providers/wip-example-17
              expirationSeconds: 3600
```

Клиент открывает `/var/run/kaname/token` заново перед каждым обновлением. Том монтируется целиком, без `subPath`.
Повторные обмены одного исходного JWT допустимы до его `exp` при действующем доверии. Access token хранится в памяти.
Обновление начинается заранее по `expires_in` с небольшим случайным разбросом, параллельные запросы делят одно обновление.
Истёкший файл требует свежей проекции. Отозванная связь даёт отказ. [Ротация файла kubelet](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#launch-a-pod-using-service-account-token-projection)

### Переход имени и граница кластера

- Точный `sub` имеет вид `system:serviceaccount:<namespace>:<name>`. При пересоздании ServiceAccount с тем же именем у данного провайдера доверие переходит новому объекту. Для управляемой остановки перед повторным использованием имени владелец отзывает ссылку через `SAKey.Revoke`.
- Удаление Pod или ServiceAccount само по себе оставляет окно до `exp` уже выданного внешнего JWT при локальной проверке. `TokenReview` в Kubernetes проверяет актуальность связанного объекта. Если нужно прекратить доступ через Р4, владелец снимает доверие в Kaname, где общий читатель отзыва проверяет и ранее выпущенные access token на поддерживаемых путях. [Связанные токены и TokenReview](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/#bound-service-account-token-volume-mechanism)
- Для переноса имени на другой SA в Kaname отозвать прежнюю ссылку, затем выпустить новую с полной проверкой Grant. Перед первым обменом получить JWT с `iat` строго после барьера смены цели.
- В общем кластере управляющий контур закрепляет владельца namespace и при подключении проверяет принадлежность точного имени. Допуски на создание Pod с этим SA, `TokenRequest` и impersonation входят в границу федерации. Один и тот же держатель имени может запросить разные `aud`, если несколько аккаунтов намеренно доверяют тому же издателю и имени.

## Профиль Iori

Идентичность размещённого приложения задаёт ровно `clusterId/accountId/applicationId`. По `clusterId` и `accountId` выбирается доверенный провайдер этого кластера в аккаунте.
Namespace равен `accountId`, имя Kubernetes ServiceAccount равно `applicationId`, `sub` равен `system:serviceaccount:<accountId>:<applicationId>`.
Та же тройка действует для всех окружений, компонентов и ревизий приложения в кластере. Раздельные права сред потребуют удостоверенной границы профиля или отдельной идентичности. [Каноническая тройка Iori](https://github.com/PRO-Robotech/iori/blob/043830e5c8c6118d33e7263c0dc7e4564f0f9a82/docs/product/production/vault-contract.md#L45-L63)

### Подтверждение и enrollment

1. Iori фиксирует намерение и декларацию. Сценарии `iori app create` и создания через портал должны сходиться к одному шагу enrollment после подтверждения ID приложения. Для приложения без привязок Vault этот шаг также обязателен, если оно использует Р4. [Квитанция регистрации приложения](https://github.com/PRO-Robotech/iori/blob/043830e5c8c6118d33e7263c0dc7e4564f0f9a82/docs/deployment/cli.md#L50-L58)
2. Внешний владелец площадки проверяет канонические ID, принадлежность аккаунта и доверенный API кластера, источник его ключей, существование namespace и SA и их текущие UID.
   Запись enrollment подтверждается через аутентифицированный управляющий контур и связывает тройку, оба UID, `providerId`, одобренную версию политики и срок подтверждения.
   Продление требует свежего чтения обоих объектов. Повтор подтверждения сверяет предыдущую версию записи, запоздавший повтор после отзыва отвергается. [Контракт управляемого SA](https://github.com/PRO-Robotech/iori/blob/043830e5c8c6118d33e7263c0dc7e4564f0f9a82/docs/product/production/implementation.md#L117-L120)
3. Уполномоченный издатель привязки создаёт или заменяет её через существующую защищённую выдачу SAKey. Связь в Kaname вступает в силу после подтверждённого enrollment.
   Контроллер читает допуск, сверяет назначение, поколение и ревизию и материализует разрешённый Pod template по контракту Iori.
   Управление IAM принадлежит Kaname. Управляемые namespace, SA и их подтверждение находятся в ведении владельца площадки. [Внешние владельцы и ограждение D6](https://github.com/PRO-Robotech/iori/blob/043830e5c8c6118d33e7263c0dc7e4564f0f9a82/docs/product/production/integration-contracts.md#L122-L134)
4. Kaname проверяет точное имя и подписанный `kubernetes.io.serviceaccount.uid`, сопоставляя их с актуальным enrollment.
   Namespace UID берётся из подтверждения владельца площадки. В стандартном JWT представлен namespace по имени.
   При обнаружении смены UID владелец закрывает прежний допуск и подтверждает новый. Предлагается ограничить срок access token сроком enrollment и распространить отзыв связи на уже выданные access token. [Формат claims Kubernetes](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/#bound-service-account-tokens)

Например, `cluster-eu/acc0123456789abcdefg/iap-0123456789abcdefg` соответствует `system:serviceaccount:acc0123456789abcdefg:iap-0123456789abcdefg`.
Контроллер получает подтверждение действующих UID. Kaname связывает точное имя с существующим SA того же аккаунта. Подтверждение для другого `clusterId` не открывает этот обмен.

### Проекция и готовность

- Для Kaname и Vault используются отдельные проекции, каждая с единственной аудиторией своего потребителя.
  Проекция Kaname монтируется только в предусмотренный доверенный агент. Приложение получает согласованный доступ через этот агент.
  Для профиля с Vault действующая проверка его роли, аудитории, Pod template и результата Injector входит в приёмку. [Vault Agent и отдельная аудитория](https://github.com/PRO-Robotech/iori/blob/043830e5c8c6118d33e7263c0dc7e4564f0f9a82/docs/product/production/vault-contract.md#L51-L63)
- Расширение admission для Р4 разрешает конкретную дополнительную проекцию только для согласованного профиля запуска. При итоговой проверке сверяются UID, происхождение Pod, профиль, допустимый контейнер и монтирование, аудитория и ревизия. Неавторизованный Pod, лишний том, подмена контейнера и запрос `TokenRequest` тенанта для управляемого SA получают отказ.
- Контроллер может запустить согласованный экземпляр для контрольного обмена после сверки enrollment.
  Готовность допуска Kaname для данной ревизии подтверждается свежим чтением активной политики, связи и UID и успешным обменом из допущенного экземпляра.
  Успех связывается с конкретными политикой, удостоверением, UID, назначением и ревизией. Для сверки используется ID события обмена, токены остаются у агента.
  Готовность ревизии Iori требует также принятых наблюдений запуска, назначения и остальных условий `ready`.
  Просроченное подтверждение, потеря источника проверки или неуспешный обмен оставляют ревизию в ожидании либо отказе. [Доказательства готовности Iori](https://github.com/PRO-Robotech/iori/blob/043830e5c8c6118d33e7263c0dc7e4564f0f9a82/docs/product/production/integration-contracts.md#L115-L128)

## Приёмочные сценарии

| Сценарий | Наблюдаемый результат |
|---|---|
| Обычный Pod с реальной проекцией переживает две ротации файла, потерю ответа обмена и перезапуск клиента | Обмены идут до и после ротации. Срок результата ограничен сроками входного JWT и цепочки доверия. |
| Одинаковый `sub` в двух аккаунтах и разные адресаты | Каждый токен выдаётся для SA своего аккаунта. Чужой провайдер, неверная подпись, двойной `aud` и неподходящая цель дают отказ. |
| Обычный KSA пересоздан под тем же именем | Новый UID с тем же `sub` получает тот же SA. После `SAKey.Revoke` отвергаются новый обмен и предъявление прежнего токена на поддерживаемых путях. |
| Iori через CLI и портал, с Vault и без него | Для всех вариантов видны актуальный enrollment и успешный обмен. Квитанция создания без enrollment не даёт готовности. |
| Iori с новым UID SA или namespace, просроченной записью либо несовпавшим `clusterId` | Admission и обмен закрываются при недействительном подтверждении. После законного повторного enrollment успешен только новый допуск. Измерены время обнаружения смены UID и предел свежести. |
| Подмена проекции Vault и Kaname, посторонний Pod с тем же SA | Перекрёстный обмен и недопущенный Pod отклоняются. Предусмотренные агенты продолжают работать со своими проекциями. |

## Границы первой версии

Доверие на стороне Kaname выдаётся отдельным точным именам. Kubernetes RBAC и правила admission управляются площадкой. Предел свежести enrollment и время доставки подтверждённого отзыва измеряются на установке. Для получателей с одной локальной проверкой подписи остаточное окно ограничивает срок access token.
