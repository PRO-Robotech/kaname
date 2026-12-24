#!/usr/bin/env python3

# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""ПОСЕВ ЦЕРЕМОНИИ: человеческий предъявитель своей церемонией службы (kaname#398).

ПРЕДМЕТ. Объявление волны церемонии (`ceremony_credentials.py`) называет этот
файл ПРОИЗВОДИТЕЛЕМ условия «предъявитель принадлежит человеку». Машинный посев
такого предъявителя не выковывает ни при каком устройстве: аккаунт принадлежит
человеку by construction, а уровень аутентификации приходит только из сессии
входа. Пока файла не было, прогонщик набора печатал «УСЛОВИЕ НЕ СОЗДАНО: …
посева церемонии нет» на каждом запуске.

ГДЕ ОН ИСПОЛНЯЕТСЯ — ТРИ РЕЖИМА.

  * Стенд оператора `own` (`.github/scripts/stand-operator.sh`, задание
    `chart-own`): зовёт его подкоманда
    `seed-ceremony` того же скрипта ПОСЛЕ `seed-login-lane`. Подкоманда выносит из
    Secret стенда листы, человека и поднимает переадресации поверхностей; адреса,
    по которым посев доказал способность, уезжают в окружение.
  * ВОЛНА (`--wave`) на автономном стенде (`.github/scripts/stand-own.sh`, задание
    `stand-ceremony`, после машинного посева): людей посев заводит сам —
    регистрацией полосой, подтверждением адреса кодом письма из приёмника писем
    стенда и входом, — куёт каждому предъявителя уровня «1» той же церемонией, а
    повышенный уровень — вторым фактором (заведение, подтверждение кодом по
    времени, Ф12): подтверждение перевыпускает сессию уровнем «2», и церемония
    под ней выдаёт токен уровня «2». Уровень и субъект каждого токена
    утверждаются по его составу. Собственные фронты этого стенда держат взаимный
    TLS, поэтому посев предъявляет им лист службы.
  * СВЁРТКА (`--failclosed`) в задании `stand`: один человек с подтверждённым
    адресом и один клиент церемонии. Предъявитель уровня «1» обязан прочитать
    личный аккаунт владельца с кодом 200 до остановки базы. В окружение уходят
    только `jwtHumanCeremony` и `ceremonyAccountId`.

ВСЁ ДЕЛАЕТСЯ ГЛАГОЛАМИ ПРОДУКТА — СЕМЬ ШАГОВ, И КАЖДЫЙ УТВЕРЖДАЕТ СВОЙ ИСХОД:

  1. чеканка бутстрап-удостоверения (`InternalBootstrapTokenService`, :9091,
     лист службы из круга чеканки) — машинный `system_admin` кластера. Его
     принимает собственный публичный фронт (`GET /iam/v1/accounts`) — иначе
     «выдано» было бы неотличимо от «выдано и негодно»;
  2. заведение ДВУХ конфиденциальных интерактивных клиентов глаголом `Create`
     (`InternalInteractiveClientService`, :9091). Глагол фронтируется краем
     (`GatewayFrontedInternalRPCs`): собственный внутренний фронт его не
     проходит by construction, и дверь у него одна — край. Края на стенде нет,
     его место занимает прогонщик, как и у полосы входа: предъявляет лист с
     именем края и пересылает принципал ТОГО машинного удостоверения, которое
     шаг 1 выковал и фронт принял. Круг вызывающих, пол подтверждения и
     проверка `system_admin` у глагола остаются продуктовыми — посев их не
     обходит, а проходит. Утверждается способ `client_secret_basic` и непустой
     секрет в ответе вызова (Р3 и Р4 приёмки секрета клиента, kaname#405);
  3. вход человека паролем через полосу (лист края) — сессия уровня 1;
  4. запрос авторизации (`GET /iam/v1/authorize`, PKCE S256) с печеньем
     сессии — `302` на адрес возврата с ровно одним кодом и `state` дословно;
  5. обмен кода (`POST /iam/v1/token`, секрет клиента схемой Basic) — токен
     доступа;
  6. рутинный глагол собственного публичного фронта (`GET /iam/v1/me`) под
     выданным токеном: субъект — ТОТ человек, что вошёл. Иначе «токен выдан» не
     значило бы «предъявитель человека есть».

ЧТО ПИШЕТСЯ — объявлено ниже и выдаётся флагом `--minted-keys` (всё, что посев
умеет писать): адреса двух поверхностей, по которым шаги доказаны; два
конфиденциальных клиента с адресами возврата (их читает набор
`kaname-authorization-code`); предъявитель человека уровня «1», его идентификатор
и почта. Режим стенда чарта сверх того заводит НАДЗОР ОБЛАКА — своего человека с
`system_admin` на кластере и вторым фактором — и пишет его адрес, пароль и секрет
фактора (`MINTED_SUPERVISOR`, kaname#468): блокировку личности в наборе
восстановления зовёт только он. Человеку стенда второй фактор заводит и снимает
набор `kaname-second-factor`. Волна пишет
сверх того `MINTED_WAVE`: тот же человек уровня «2» и его личный аккаунт, второй
человек без выдач, приглашаемый человек и слоты заведения аккаунта. Чего не
пишет ни один режим: слот повышенного уровня машинного распорядителя
(`jwtAccountAdminAStepUp`) — его пишет машинный посев.

ИСХОДЫ — ТРИ, И ОНИ РАЗЛИЧАЮТСЯ КОДОМ:

    0  — предъявители людей выкованы и приняты фронтом, окружение записано;
    1  — НАХОДКА: продукт ответил не по контракту там, где посев предъявил всё,
         чего контракт требует. Вердикт о дереве;
   75  — УСЛОВИЕ НЕ СОЗДАНО: поверхность недостижима, листа нет, нет `grpcurl`,
         стенд не передал человека либо не назван приёмник писем.
         Вердикта о дереве нет НИ ОДНОГО.

СЕКРЕТЫ НЕ ПЕЧАТАЮТСЯ НИКОГДА — ни пароль, ни секрет клиента, ни токен: журнал
прогона публичного репозитория читает кто угодно. Пароль и почта приходят
переменными окружения процесса, а не аргументами; пароли людей волны случайны,
у каждого свой, и из процесса посева не выходят.

САМОПРОВЕРКА — `--self-test`: подставной стенд по каждой оси, где каждая
инъекция меняет ОДИН факт против законного мира — в обоих режимах; код по
времени — по вектору RFC 6238; сходимость объявленных ключей с записью в обе
стороны; поверхность и природа ключей — те, что выводит перепись долга. Мир
волны не снисходительнее стенда: письмо приходит позже ответа глагола, второе
раньше интервала Р9 отвергается `429`, а ожидание идёт по часам мира.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import pathlib
import secrets
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

RC_FINDING = 1
RC_UNMET = 75

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]

# Запись окружения и исход «условие не создано» — ОДНИ на все посевы: копия
# разошлась бы с первой молча.
sys.path.insert(0, str(HERE))
import seed_login_lane as lane_seed  # noqa: E402
import seed_own_stand as own_seed  # noqa: E402
from seed_own_stand import Unmet, write_env  # noqa: E402
from seed_login_lane import LaneHttp, cookie_value, form_token, message_of  # noqa: E402

# ─────────────────────────────────────────────────────────────────────────────
# КЛЮЧИ ОКРУЖЕНИЯ, КОТОРЫЕ ЭТОТ ПОСЕВ ПИШЕТ. Перепись долга спрашивает их у
# САМОГО посева (`--minted-keys`); сходимость объявления с записью держит
# самопроверка, в обе стороны.
# ─────────────────────────────────────────────────────────────────────────────
MINTED_ADDRESSES = ("iamRegistryTokenBaseUrl", "ownRestBaseUrl")
MINTED_CLIENTS = ("oauthClientId", "oauthClientSecret", "oauthRedirectUri",
                  "oauthRedirectUriAlt", "oauthOtherClientId", "oauthOtherClientSecret")
# Предъявитель человека и его идентичность — ключи ЦЕРЕМОНИИ
# (`newman-suite-debt.py`, `is_ceremony_key`): их производит только вход человека.
MINTED_CEREMONY = ("jwtHumanCeremony", "ceremonyUserId", "ceremonyEmail")

# ─── ВОЛНА ЦЕРЕМОНИИ (`--wave`): люди, которых ждут коллекции волны ─────────
#
# Объявление волны (`ceremony_credentials.py --stems`) выводит из дерева
# коллекции, которым нужен человеческий предъявитель, и ключи, которых каждая
# ждёт. Здесь — ПРОИЗВОДИТЕЛЬ этих ключей: каждый человек заводится глаголами
# продукта (регистрация полосой, подтверждение адреса кодом письма, вход), его
# предъявитель куётся своей церемонией службы, а повышенный уровень — вторым
# фактором (заведение и подтверждение кодом по времени, Ф12): подтверждение
# перевыпускает сессию уровнем «2», и церемония под ней выдаёт токен того же
# уровня. Уровень токена УТВЕРЖДАЕТСЯ по его составу (`acr`), а не
# предполагается: токен «повышенного» уровня, выданный уровнем «1», дал бы
# кейс, проверивший не порог, а подстановку.
#
# СЛОТЫ ЗАВЕДЕНИЯ АККАУНТА: одна личность — один аккаунт волны. Заведение
# списывается с темпа личности (`authn.registration.admissions-per-window`), а
# регистрация уже занимает у человека одно место — личный аккаунт. Поэтому
# кейс, заводящий аккаунт, приводит СВОЮ личность; складывать заведения разных
# кейсов в одного человека значит воспроизводить сценарий, который продукт
# отвергает. Имена слотов — те, что читают кейсы (`cases/iam-account.py`,
# `cases/iam-account-redesign.py`, `cases/rbac-visibility-set.py`).
ADMISSION_SLOTS = ("AccCrud", "AccBvaMin", "AccBvaMax", "AccLsop", "AccRsv",
                   "AccRdDerive", "AccRdSaga", "AccRdRestrict", "RbacVisSet",
                   # Арендаторы полосы «идентификатор указан при создании» (kaname#549,
                   # приёмка account-id-may-be-supplied-at-create §6.2): по человеку на
                   # заводящий сценарий и один общий для незаводящих.
                   "AidTen01", "AidTen21", "AidTen23", "AidTen25", "AidTenShared",
                   # Редакция 7 (kaname#1052, §6.2): по человеку на заводящие AID-32 и AID-37.
                   "AidTen32", "AidTen37")

# СЛОТЫ УХОДЯЩЕГО АРЕНДАТОРА (kaname#664, приёмка
# own-account-and-identity-are-removed-in-order, S4 и близнецы KN664-11/36).
# Кейс снимает у человека проект, аккаунт и самого человека — это
# РАСХОДУЮЩИЙ сценарий, и человек у него свой: общий человек церемонии после
# такого кейса исчез бы у соседних наборов. Слотов два, по одному на
# вызывающего: сам арендатор (KN664-50) и администратор облака (KN664-51).
LEAVE_SLOTS = ("Kn664Leave", "Kn664Cloud")

# СЛОТЫ АДМИНИСТРАТОРОВ ОБЛАКА (kaname#549, §6.2 приёмки). Тот же человек слота,
# и посев выдаёт ему `system_admin` на кластере глаголом
# `InternalClusterService.GrantAdmin` под машинным `system_admin` шага 1 — так же,
# как шаг 2 проходит внутренний глагол заведения клиента. Выдача утверждается
# ВОПРОСОМ, на который отвечает только администратор облака (чтение посеянного
# служебного аккаунта под предъявителем слота), прежде чем слот уезжает в
# окружение: «выдано» не должно быть неотличимо от «выдано и не видно модели».
# Правило слотов то же — один заводящий сценарий, один человек.
ADMIN_SLOTS = ("AidAdm03", "AidAdm04", "AidAdm12", "AidAdm13", "AidAdm16",
               "AidAdm19", "AidAdm22", "AidAdmShared",
               # Редакция 7 (kaname#1052, §6.2): администраторы заводящих AID-28, 30, 32, 37.
               "AidAdm28", "AidAdm30", "AidAdm32", "AidAdm37",
               # Администратор облака публичного набора администраторов кластера
               # (`cases/kaname-cluster-admins.py`, kaname#661, приёмка ADM-CA §4):
               # `h-admin/1` и `h-admin/2` — один человек двумя уровнями.
               "CapAdmin")

# ─── ПУБЛИЧНЫЙ НАБОР АДМИНИСТРАТОРОВ КЛАСТЕРА (kaname#661, приёмка ADM-CA §4) ───
#
# Сверх слота администратора набору нужны свои люди и своя учётка, каждый — на
# прогон, а не общий с соседями: набор назначает и снимает, и общая цель делала
# бы вердикт функцией порядка прогонов.
#
#   * `h-plain` (`CAP_PLAIN_SLOT`) — человек обоих уровней БЕЗ выдач на кластере;
#     отсутствие выдачи утверждается ТЕМ ЖЕ вопросом, которым слоты
#     администраторов утверждают её наличие, — и вопрос обязан ответить отказом;
#   * `target` — человек-цель назначения с НЕПУСТЫМ отображаемым именем. Своей
#     регистрацией имя не задать (полоса отвергает поле как лишнее), правкой
#     человека тоже, поэтому он заводится ПРИГЛАШЕНИЕМ администратора набора в
#     его личный аккаунт с `displayName`, а затем регистрируется тем же адресом и
#     подтверждает его кодом письма. Имя утверждается непустым и равным заданному
#     ДО записи ключа: на пустом имени проба транспорта (Н1) зелена без правки;
#   * `blocked` — активный человек, которого блокирует и разблокирует сам набор
#     (CAP-12): у приглашения без подтверждения внешней личности нет, и
#     блокировать его продукт не даёт;
#   * `sva-target` — включённая служебная учётка-цель в личном аккаунте
#     администратора набора.
CAP_PLAIN_SLOT = "CapPlain"
CAP_TARGET_NAME = "CAP target {}"
MINTED_CAP = ("ceremonyCapAdminEmail", "ceremonyCapAdminAccountId",
              "ceremonyCapBlockedUserId", "ceremonyCapTargetUserId",
              "ceremonyCapTargetEmail", "ceremonyCapTargetDisplayName",
              "ceremonyCapSvaTargetId")

# Посеянный служебный аккаунт: есть в каждой установке (миграция), и чужой ему
# читает только администратор облака — это и есть вопрос-доказательство выдачи.
SEEDED_SYSTEM_ACCOUNT = "acc1a18042d81fb438d6"
ADMIN_PROOF_BUDGET_S = 30.0
ADMIN_PROOF_STEP_S = 1.0


def slot_keys(slot: str) -> tuple[str, str, str]:
    """Ключи слота: предъявитель уровня «1», уровня «2» и идентификатор человека."""
    return f"jwtHuman{slot}", f"jwtHuman{slot}StepUp", f"human{slot}UserId"


MINTED_WAVE = (
    # Тот же человек церемонии — повышенным уровнем, и аккаунт, которым он владеет
    # (личный аккаунт регистрации: известный id, не зависящий от порядка коллекций).
    "jwtHumanCeremonyStepUp", "ceremonyAccountId",
    # Точный личный аккаунт H нужен для Дано после планового перезапуска.
    "ceremonyEscAccountId",
    "jwtHumanGroupCeremony", "ceremonyGroupUserId", "ceremonyGroupEmail",
    # ВТОРОЙ человек, которому на арендаторах посева не выдано ничего.
    "jwtHumanCeremonyNoBindings", "ceremonyNoBindingsUserId",
    # Человек, которого кейс ПРИГЛАШАЕТ (`iam-user.py`,
    # IAM-USR-INV-FLOW-INVITEE-GETS-ACCESS): с kaname#456 выдачи действуют только
    # на человека с подтверждённым адресом, и приглашённый, ни разу не входивший,
    # права не держит by construction. Предъявитель ему не нужен — доступ судит
    # проба модели прав, — нужны адрес и строка, которую приглашение обязано найти.
    "ceremonyInviteeEmail", "ceremonyInviteeUserId",
) + tuple(k for s in ADMISSION_SLOTS + LEAVE_SLOTS + ADMIN_SLOTS + (CAP_PLAIN_SLOT, "Esc")
          for k in slot_keys(s)) + MINTED_CAP
# Чего волна НЕ пишет, хотя имя похоже: `jwtAccountAdminAStepUp`. Это слот ТОГО
# ЖЕ машинного распорядителя, что `jwtAccountAdminA` (кейсы выпускают под одним и
# опрашивают под другим), а машине уровень не поднимается и не нужен — его пишет
# машинный посев (`seed_own_stand.py`, `MINTED_CREDENTIALS`).

# ─── НАДЗОР ОБЛАКА НА СТЕНДЕ ЧАРТА (kaname#468) ─────────────────────────────
#
# Позиции Ф5-17 и Ф5-25 (в) приёмки восстановления начинаются с личности,
# заблокированной администратором. Блокировку производит `UserService.Block`:
# отношение `identity_suspender` (надзор облака — `system_admin` на кластере) и пол
# уровня «2». Набор восстановления гоняется на стенде чарта, и посев здесь заводит
# такого администратора — своего человека, а не человека стенда: того читают
# соседние наборы, и выданное ему право изменило бы их предмет.
#
# ПИШУТСЯ УДОСТОВЕРЕНИЯ ВХОДА, А НЕ ПРЕДЪЯВИТЕЛЬ — по двум причинам, каждой
# достаточно. (1) Ключ предъявителя человека — ключ ЦЕРЕМОНИИ (`is_ceremony_key`
# переписи), и коллекция, которая его читает, уходит в волну церемонии
# автономного стенда, где полосы восстановления нет. (2) Предъявитель, выкованный
# посевом, стареет между посевом и прогоном. Кейс поэтому куёт его сам: вход
# паролем со вторым фактором (сессия «2») → код авторизации → обмен — той же
# церемонией, что набор ключей доступа. Пишутся адрес, пароль и секрет фактора —
# та же природа, что у `loginLaneEmail`/`loginLanePassword` человека стенда.
#
# Выдача утверждается ДО записи: предъявитель уровня «2» этого человека читает
# посеянный служебный аккаунт (`prove_cluster_admin`). Стенд волны надзора не
# заводит — волна этих ключей не пишет (`WAVE_KEYS`).
MINTED_SUPERVISOR = ("cloudSupervisorEmail", "cloudSupervisorPassword",
                     "cloudSupervisorTotpSecret")

WAVE_KEYS = MINTED_ADDRESSES + MINTED_CLIENTS + MINTED_CEREMONY + MINTED_WAVE
MINTED_KEYS = WAVE_KEYS + MINTED_SUPERVISOR

# Поверхность, которой зачитываются эти ключи: у собственных HTTP-дверей службы
# ярлык переписи один. Самопроверка сверяет строку с выводом переписи.
MINTED_SURFACE = "служба (собственный REST-фронт)"

ENV_EMAIL = "KANAME_STAND_LANE_EMAIL"
ENV_PASSWORD = "KANAME_STAND_LANE_PASSWORD"

# Адреса возврата — значения, которыми клиентов заводил прежний набор
# интерактивного клиента этого дерева; набор переехал к краю платформы
# (`PRO-Robotech/kacho:gateway/tests/newman/cases/iam-interactive-client.py`, первый
# адрес там тот же). Слушать по ним не нужно: предмет — куда служба СОГЛАСНА
# доставить код.
REDIRECT = "https://api.kacho.local/auth/callback"
REDIRECT_ALT = "https://api.kacho.local/auth/callback2"

PRINCIPAL_TYPE_MD = "x-kacho-principal-type"
PRINCIPAL_ID_MD = "x-kacho-principal-id"
BOOTSTRAP_METHOD = "kaname.cloud.iam.v1.InternalBootstrapTokenService/MintBootstrapToken"
BOOTSTRAP_PROTO = "kaname/cloud/iam/v1/internal_bootstrap_token_service.proto"
CREATE_METHOD = "kaname.cloud.iam.v1.InternalInteractiveClientService/Create"
CREATE_PROTO = "kaname/cloud/iam/v1/internal_interactive_client_service.proto"
GRANT_ADMIN_METHOD = "kaname.cloud.iam.v1.InternalClusterService/GrantAdmin"
GRANT_ADMIN_PROTO = "kaname/cloud/iam/v1/internal_cluster_service.proto"
SECRET_METHOD = "client_secret_basic"
STATE_BYTES = 32


class Finding(Exception):
    """Продукт ответил не по контракту там, где посев предъявил требуемое."""


# Находка любого из трёх посевов, чьи глаголы здесь зовутся, — одна категория
# исхода: отказ продукта там, где посев предъявил требуемое. Непойманная находка
# соседа вышла бы трассировкой, и код 1 совпал бы с находкой лишь случайно.
FINDINGS = (Finding, lane_seed.Finding, own_seed.Finding)


def say(msg: str) -> None:
    print(msg, flush=True)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# ─────────────────────────── транспорт ───────────────────────────────────────


class Surfaces:
    """Настоящие поверхности стенда: gRPC :9091 через `grpcurl`, HTTP — urllib.

    Имя сервера ПРОВЕРЯЕТСЯ у каждой HTTP-поверхности (лист стенда выписан и на
    127.0.0.1): снять проверку значило бы перестать проверять то, ради чего TLS
    на этой посадке и включён.
    """

    def __init__(self, pki: pathlib.Path, grpc_addr: str, issuance: str, own: str,
                 proto_root: pathlib.Path, present_service_leaf: bool = False, verify_grpc: bool = False):
        for f in ("ca.crt", "srv.crt", "srv.key", "edge.crt", "edge.key"):
            if not (pki / f).is_file():
                raise Unmet(f"нет {pki / f} — стенд не выносил листы")
        if not shutil.which("grpcurl"):
            raise Unmet("нет grpcurl — у чеканки бутстрапа и заведения клиента REST-двери, "
                        "которую посев вправе пройти, нет")
        if not (proto_root / CREATE_PROTO).is_file():
            raise Unmet(f"{proto_root} не несёт {CREATE_PROTO}")
        self.pki, self.grpc, self.proto = pki, grpc_addr, proto_root
        self.verify_grpc = verify_grpc
        self.issuance, self.own = issuance.rstrip("/"), own.rstrip("/")
        self.ctx = ssl.create_default_context(cafile=str(pki / "ca.crt"))
        # ЛИСТ СЛУЖБЫ НА HTTP-ДВЕРЯХ — ПО ПОСАДКЕ, А НЕ ВСЕГДА. Автономный стенд
        # (`stand-own.sh`) держит собственные фронты во взаимном TLS (`mutual`), и
        # без клиентского листа рукопожатие обрывается раньше всякого ответа; его
        # прогонщик набора предъявляет тот же лист службы. Стенд чарта листа от
        # этих дверей не требует, и его лист службы выписан для роли сервера:
        # предъявлять его там значило бы менять условие, при котором посев доказан.
        if present_service_leaf:
            self.ctx.load_cert_chain(str(pki / "srv.crt"), str(pki / "srv.key"))

    def _grpcurl(self, leaf: str, proto: str, method: str, body: dict,
                 headers: tuple[str, ...] = ()) -> tuple[int, str]:
        trust = ["-cacert", str(self.pki / "ca.crt")] if self.verify_grpc else ["-insecure"]
        args = ["grpcurl", *trust, "-max-time", "20",
                "-cert", str(self.pki / f"{leaf}.crt"), "-key", str(self.pki / f"{leaf}.key"),
                "-import-path", str(self.proto), "-proto", proto]
        for h in headers:
            args += ["-H", h]
        args += ["-d", "@", self.grpc, method]
        try:
            proc = subprocess.run(args, input=json.dumps(body), capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            raise Unmet(f"{self.grpc} не ответил за 60 с ({method})") from None
        out = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode != 0 and ("connection refused" in out or "context deadline" in out
                                     or "no such host" in out):
            raise Unmet(f"{self.grpc} недостижим ({method})")
        if self.verify_grpc and proc.returncode:
            # Не печатаем ответ с содержимым запроса или удостоверениями в CI.
            status = re.search(r"^\s*Code: ([A-Za-z]+)\s*$", proc.stderr, re.M)
            return proc.returncode, status[1] if status else "соединение или вызов отклонены"
        return proc.returncode, proc.stdout if proc.returncode == 0 else out

    def mint(self) -> dict:
        rc, out = self._grpcurl("srv", BOOTSTRAP_PROTO, BOOTSTRAP_METHOD, {})
        if rc != 0:
            raise Finding(f"чеканка бутстрапа отказала (grpcurl rc={rc}): {out.strip()[:300]}")
        return json.loads(out or "{}")

    def create_client(self, principal_id: str, name: str, redirects: list[str]) -> tuple[int, str]:
        return self._grpcurl(
            "edge", CREATE_PROTO, CREATE_METHOD,
            {"name": name, "redirect_uris": redirects},
            (f"{PRINCIPAL_TYPE_MD}: service_account", f"{PRINCIPAL_ID_MD}: {principal_id}"))

    def grant_admin(self, principal_id: str, user_id: str) -> tuple[int, str]:
        return self._grpcurl(
            "edge", GRANT_ADMIN_PROTO, GRANT_ADMIN_METHOD,
            {"subject_type": "USER", "subject_id": user_id},
            (f"{PRINCIPAL_TYPE_MD}: service_account", f"{PRINCIPAL_ID_MD}: {principal_id}"))

    def http(self, url: str, *, method: str = "GET", headers: dict | None = None,
             form: dict | None = None) -> tuple[int, dict, str]:
        """(код, заголовки, тело). Перенаправлению НЕ следуем: предмет — сам `302`."""
        data = None
        hdrs = dict(headers or {})
        if form is not None:
            data = urllib.parse.urlencode(form).encode("utf-8")
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):  # noqa: ANN002, ANN003
                return None

        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.ctx), _NoRedirect)
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        try:
            with opener.open(req, timeout=30) as r:
                return r.status, dict(r.headers.items()), r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers.items()), e.read().decode("utf-8", "replace")
        except (urllib.error.URLError, ssl.SSLError, OSError, socket.timeout) as e:
            raise Unmet(f"{url.split('?')[0]} недостижим: {e}") from None


# ─────────────────────────── шаги посева ─────────────────────────────────────


def bootstrap(stand) -> tuple[str, str]:
    """Машинный `system_admin`, которого фронт ПРИНЯЛ: (токен, идентификатор)."""
    body = stand.mint()
    token, principal = body.get("accessToken") or "", body.get("principalId") or ""
    if not token or not principal:
        raise Finding(f"чеканка ответила без accessToken либо principalId: ключи {sorted(body)}")
    code, _, text = stand.http(f"{stand.own}/iam/v1/accounts?pageSize=1",
                               headers={"Authorization": "Bearer " + token})
    if code != 200:
        raise Finding(f"собственный фронт НЕ ПРИНЯЛ бутстрап-удостоверение: код {code} "
                      f"({message_of(text)!r}) — пересылать принципал, которого фронт не "
                      f"признаёт, посев не вправе")
    return token, principal


def create_confidential(stand, principal: str, name: str, redirects: list[str]) -> tuple[str, str]:
    """Конфиденциальный клиент глаголом `Create`: (clientId, секрет)."""
    rc, out = stand.create_client(principal, name, redirects)
    if rc != 0:
        raise Finding(f"Create {name}: глагол отказал (grpcurl rc={rc}): {out.strip()[:300]}")
    try:
        op = json.loads(out or "{}")
    except json.JSONDecodeError:
        raise Finding(f"Create {name}: ответ не JSON") from None
    if not op.get("done") or op.get("error"):
        raise Finding(f"Create {name}: операция не завершилась успехом синхронно "
                      f"(done={op.get('done')!r}, error={op.get('error')!r}) — секрет "
                      f"показывается ТОЛЬКО ответом вызова, и опрашивать его нечем")
    resp = op.get("response") or {}
    client = resp.get("interactiveClient") or {}
    method = client.get("tokenEndpointAuthMethod", "")
    secret, client_id = resp.get("clientSecret") or "", client.get("clientId") or ""
    if method != SECRET_METHOD:
        raise Finding(f"Create {name}: способ {method!r}, а посадка own заводит клиента "
                      f"конфиденциальным ({SECRET_METHOD}, Р3) — церемонии нечем доказать клиента")
    if not secret or not client_id:
        raise Finding(f"Create {name}: способ секретом, а {'секрета' if not secret else 'clientId'} "
                      f"в ответе вызова нет (Р4: непуст ровно тогда, когда способ — секретом)")
    if sorted(client.get("redirectUris") or []) != sorted(redirects):
        raise Finding(f"Create {name}: адреса возврата не совпали с заведёнными")
    return client_id, secret


def grant_cluster_admin(stand, principal: str, user: str) -> None:
    """`system_admin` на кластере человеку слота глаголом `GrantAdmin`."""
    rc, out = stand.grant_admin(principal, user)
    if rc != 0:
        raise Finding(f"GrantAdmin {user}: глагол отказал (grpcurl rc={rc}): {out.strip()[:300]}")
    try:
        op = json.loads(out or "{}")
    except json.JSONDecodeError:
        raise Finding(f"GrantAdmin {user}: ответ не JSON") from None
    if op.get("error"):
        raise Finding(f"GrantAdmin {user}: операция завершилась ошибкой {op.get('error')!r}")


def prove_cluster_admin(stand, http, token: str, user: str, sleep=time.sleep) -> None:
    """Выдача видна модели: предъявитель слота читает посеянный служебный аккаунт.

    Чужой этому аккаунту читает его только администратор облака, поэтому `200`
    здесь и есть исход выдачи. Ожидание — до предмета, с конечным бюджетом: окно
    материализации выдачи законно, бесконечное ожидание — нет."""
    waited, code = 0.0, 0
    while True:
        code, body = http.json_ask(f"{stand.own}/iam/v1/accounts/{SEEDED_SYSTEM_ACCOUNT}", token=token)
        if code == 200 and (body or {}).get("id") == SEEDED_SYSTEM_ACCOUNT:
            return
        if waited >= ADMIN_PROOF_BUDGET_S:
            break
        sleep(ADMIN_PROOF_STEP_S)
        waited += ADMIN_PROOF_STEP_S
    raise Finding(f"выдача system_admin человеку {user} не видна модели: чтение посеянного "
                  f"служебного аккаунта под его предъявителем — код {code} за "
                  f"{ADMIN_PROOF_BUDGET_S:.0f} с")


def prove_not_cluster_admin(stand, http, token: str, user: str) -> None:
    """Выдачи НЕТ: тот же вопрос, что у `prove_cluster_admin`, обязан ответить
    отказом. Ожидания нет — отсутствию нечего материализоваться, а `200` здесь
    означает, что человек без выдач читает чужое как администратор облака."""
    code, body = http.json_ask(f"{stand.own}/iam/v1/accounts/{SEEDED_SYSTEM_ACCOUNT}", token=token)
    if code == 200:
        raise Finding(f"человек {user} без выдач читает посеянный служебный аккаунт — "
                      f"отрицанию набора нечем служить")
    if code not in (403, 404):
        raise Finding(f"вопрос-доказательство об отсутствии выдачи у {user} ответил кодом "
                      f"{code} ({json.dumps(body, ensure_ascii=False)[:200]}) — ни отказа, "
                      f"ни сокрытия")


def _await_verification_code(mailbox, email: str, sleep) -> str | None:
    """Код ПЕРВОГО письма с кодом подтверждения по адресу.

    У приглашённого в приёмнике лежит ещё и письмо приглашения — оно кода не
    несёт и может прийти раньше либо позже письма регистрации (обе очереди
    асинхронны). Поэтому ждётся письмо С КОДОМ, а не «письмо сверх прочитанных»:
    иначе письмо приглашения читалось бы письмом регистрации, кода в нём не
    находилось, и посев просил бы второе письмо раньше интервала Р9 (`429`)."""
    for _ in range(max(1, own_seed.LETTER_BUDGET_S // own_seed.LETTER_POLL_S)):
        for letter in mailbox.letters(email):
            code = own_seed.code_of(letter)
            if code:
                return code
        sleep(own_seed.LETTER_POLL_S)
    return None


def _activate_invited(lane, mailbox, email: str, sleep) -> str:
    """Приглашённый регистрируется тем же адресом и подтверждает его кодом
    письма регистрации; возвращает id человека, названный входом."""
    password = secrets.token_urlsafe(24)
    lane_seed.register(lane, email, password)
    code = _await_verification_code(mailbox, email, sleep)
    if code is None:
        raise Finding(f"письмо подтверждения адреса приглашённой цели не дошло до "
                      f"приёмника писем стенда за {own_seed.LETTER_BUDGET_S} с")
    first = lane_seed.login(lane, email, password)
    if first is None:
        raise Finding("вход приглашённой цели сразу после регистрации отвергнут (401)")
    if not first["verified"]:
        lane_seed.confirm(lane, first["bearer"], code)
    return human_session(lane, email, password)[1]


def seed_cap(stand, lane, http, mailbox, person, ceremony, boot: str,
             admin: tuple[str, str, str], domain: str, suffix: str,
             people_ids=(), sleep=time.sleep) -> dict:
    """Условие публичного набора администраторов кластера (приёмка ADM-CA §4).

    `admin` — (адрес, предъявитель уровня «2», id) человека слота `CapAdmin`.
    `person`/`ceremony` — заводящие помощники волны; `people_ids` — уже
    заведённые люди волны (цель обязана быть другим человеком)."""
    email, step_up, admin_id = admin
    out: dict[str, str] = {"ceremonyCapAdminEmail": email}
    tenant = own_seed.resolve_tenant(http, stand.own, boot, email)
    if tenant["userId"] != admin_id:
        raise Finding("личный аккаунт администратора набора найден у другого человека")
    out["ceremonyCapAdminAccountId"] = tenant["accountId"]

    _, sp, plain = person(slot_slug(CAP_PLAIN_SLOT))
    k1, k2, kid = slot_keys(CAP_PLAIN_SLOT)
    out[k1] = ceremony(sp, plain, "1")
    out[k2] = ceremony(level2_session(lane, sp), plain, "2")
    out[kid] = plain
    prove_not_cluster_admin(stand, http, out[k2], plain)
    say("  ok   h-plain набора администраторов: уровни «1» и «2», выдачи на кластере нет")

    _, _, blocked = person("cap-blocked")
    out["ceremonyCapBlockedUserId"] = blocked

    name = CAP_TARGET_NAME.format(suffix)
    target_email = f"ceremony-cap-target-{suffix}@{domain}"
    own_seed.post_operation(http, stand.own, step_up, "/iam/v1/memberships",
                            {"accountId": tenant["accountId"], "email": target_email, "displayName": name},
                            "приглашение цели набора администраторов")
    invited = own_seed.listed_fixture(http, stand.own, step_up, "users", "users",
                                      {"accountId": tenant["accountId"]}, {"email": target_email},
                                      "приглашённый участник")
    target = invited.get("id") or ""
    if not target:
        raise Finding("приглашение цели завершилось без идентификатора человека")
    registered = _activate_invited(lane, mailbox, target_email, sleep)
    if registered in people_ids:
        raise Finding("приглашённая цель получила идентификатор уже заведённого человека")
    if registered != target:
        raise Finding(f"регистрация приглашённой цели дала другого человека ({registered}), "
                      f"чем нашло приглашение ({target})")
    code, row = http.json_ask(f"{stand.own}/iam/v1/users/{target}", token=boot)
    shown = (row or {}).get("displayName") or ""
    if code != 200 or not shown or shown != name:
        raise Finding(f"отображаемое имя цели после активации {shown!r} (код {code}), ждали "
                      f"{name!r} — на пустом имени утверждение о нём не различает правку")
    out.update({"ceremonyCapTargetUserId": target, "ceremonyCapTargetEmail": target_email,
                "ceremonyCapTargetDisplayName": name})
    say("  ok   цель набора: приглашена с именем, зарегистрирована, имя сохранено активацией")

    sva = own_seed.create_named_fixture(http, stand.own, step_up, "/iam/v1/serviceAccounts",
                                  {"accountId": tenant["accountId"],
                                   "name": f"cap-sva-target-{suffix}"},
                                  "служебная учётка-цель набора администраторов")
    if not (sva.get("id") or "").startswith("sva") or sva.get("enabled") is False:
        raise Finding(f"служебная учётка-цель заведена не включённой либо без id: {sva}")
    out["ceremonyCapSvaTargetId"] = sva["id"]
    say("  ok   служебная учётка-цель набора: заведена и включена")
    return out


def human_session(lane, email: str, password: str) -> tuple[str, str]:
    """Вход паролем через полосу: (печенье сессии, идентификатор человека)."""
    token, ctx = form_token(lane, "login")
    code, sc, text = lane.ask("POST", "/iam/v1/auth/login",
                              body={"email": email, "password": password, "csrfToken": token},
                              cookies={"kaname_form": ctx})
    if code != 200:
        raise Finding(f"вход человека стенда: ждали 200, получили {code} ({message_of(text)!r}) — "
                      f"посев полосы входа (`seed-login-lane`) доказал этот же вход раньше")
    session = cookie_value(sc, "kaname_session")
    try:
        body = json.loads(text or "{}")
    except json.JSONDecodeError:
        body = {}
    user = (body.get("user") or {}).get("id") or ""
    if not session or not user:
        raise Finding("вход ответил 200 без печенья kaname_session либо без user.id")
    return session, user


def authorize(stand, client_id: str, redirect: str, session: str) -> tuple[str, str]:
    """Код авторизации: (код, code_verifier). `302` на адрес возврата, `state` дословно."""
    verifier = b64u(secrets.token_bytes(32))
    state = b64u(secrets.token_bytes(STATE_BYTES))
    challenge = b64u(hashlib.sha256(verifier.encode("ascii")).digest())
    q = urllib.parse.urlencode({
        "response_type": "code", "client_id": client_id, "redirect_uri": redirect,
        "scope": "openid", "state": state, "code_challenge": challenge,
        "code_challenge_method": "S256"})
    code, hdrs, text = stand.http(f"{stand.issuance}/iam/v1/authorize?{q}",
                                  headers={"Cookie": "kaname_session=" + session})
    loc = next((v for k, v in hdrs.items() if k.lower() == "location"), "")
    if code != 302 or not loc:
        raise Finding(f"авторизация: ждали 302 с Location, получили {code} "
                      f"({message_of(text)!r})")
    base, _, query = loc.partition("?")
    got = urllib.parse.parse_qs(query.split("#")[0])
    if base != redirect or got.get("state") != [state] or len(got.get("code", [])) != 1:
        raise Finding(f"авторизация: перенаправление не на адрес возврата, без ровно одного "
                      f"кода либо без state дословно (error={got.get('error')})")
    return got["code"][0], verifier


def exchange(stand, client_id: str, secret: str, code: str, verifier: str,
             redirect: str) -> str:
    """Обмен кода секретом клиента схемой Basic (RFC 6749 §2.3.1): токен доступа."""
    basic = base64.b64encode((urllib.parse.quote(client_id, safe="") + ":"
                              + urllib.parse.quote(secret, safe="")).encode()).decode()
    status, _, text = stand.http(
        f"{stand.issuance}/iam/v1/token", method="POST",
        headers={"Authorization": "Basic " + basic, "Accept": "application/json"},
        form={"grant_type": "authorization_code", "code": code,
              "redirect_uri": redirect, "code_verifier": verifier})
    if status != 200:
        raise Finding(f"обмен кода: ждали 200, получили {status} ({message_of(text)!r})")
    try:
        token = json.loads(text or "{}").get("access_token") or ""
    except json.JSONDecodeError:
        token = ""
    if not token:
        raise Finding("обмен кода ответил 200 без access_token")
    return token


def assert_human(stand, token: str, user: str) -> str:
    """Фронт принимает токен, и субъект — ТОТ человек. Возвращает почту."""
    code, _, text = stand.http(f"{stand.own}/iam/v1/me",
                               headers={"Authorization": "Bearer " + token})
    if code != 200:
        raise Finding(f"собственный фронт НЕ ПРИНЯЛ токен церемонии: код {code} "
                      f"({message_of(text)!r})")
    try:
        me = json.loads(text or "{}")
    except json.JSONDecodeError:
        me = {}
    if me.get("subject") != "user:" + user or me.get("userId") != user:
        raise Finding(f"токен церемонии принят, а субъект — не вошедший человек "
                      f"(subject={me.get('subject')!r})")
    return str(me.get("email") or "")


def seed(stand, lane, email: str, password: str, suffix: str, *, http, mailbox,
         domain: str, sleep=time.sleep) -> dict:
    """Семь шагов и надзор облака; результат — значения ключей (секреты в журнал
    не уезжают). `http` — фронт под предъявителем (чтение доказательства выдачи),
    `mailbox` — приёмник писем стенда, `domain` — домен адреса надзора."""
    _, principal = bootstrap(stand)
    say("  ok   машинный system_admin выкован чеканкой и принят фронтом")
    cid, csec = create_confidential(stand, principal, f"ceremony-a-{suffix}",
                                    [REDIRECT, REDIRECT_ALT])
    oid, osec = create_confidential(stand, principal, f"ceremony-b-{suffix}", [REDIRECT])
    say("  ok   два конфиденциальных клиента заведены глаголом Create (способ секретом)")
    session, user = human_session(lane, email, password)
    say("  ok   человек вошёл паролем через полосу")
    code, verifier = authorize(stand, cid, REDIRECT, session)
    say("  ok   точка авторизации выдала код перенаправлением")
    token = exchange(stand, cid, csec, code, verifier, REDIRECT)
    say("  ok   код обменян секретом клиента на токен")
    shown = assert_human(stand, token, user)
    say("  ok   собственный фронт принял токен, субъект — вошедший человек")
    values = {"iamRegistryTokenBaseUrl": stand.issuance, "ownRestBaseUrl": stand.own,
              "oauthClientId": cid, "oauthClientSecret": csec,
              "oauthRedirectUri": REDIRECT, "oauthRedirectUriAlt": REDIRECT_ALT,
              "oauthOtherClientId": oid, "oauthOtherClientSecret": osec,
              "jwtHumanCeremony": token, "ceremonyUserId": user,
              "ceremonyEmail": shown or email}
    values.update(seed_supervisor(stand, lane, http, mailbox, principal, (cid, csec),
                                  suffix, domain, sleep))
    return values


def seed_supervisor(stand, lane, http, mailbox, principal: str, client: tuple[str, str],
                    suffix: str, domain: str, sleep=time.sleep) -> dict:
    """Надзор облака стенда чарта: свой человек, второй фактор, `system_admin`.

    Выдача утверждается предъявителем уровня «2» этого человека — тем уровнем,
    которого требует блокировка, — прежде чем удостоверения уезжают в окружение."""
    email = f"cloud-supervisor-{suffix}@{domain}"
    password = secrets.token_urlsafe(24)
    session, user = new_human(lane, mailbox, email, password, sleep)
    raised, secret = enroll_second_factor(lane, session)
    grant_cluster_admin(stand, principal, user)
    bearer, _ = ceremony_bearer(stand, client, raised, user, "2")
    prove_cluster_admin(stand, http, bearer, user, sleep)
    say("  ok   надзор облака: свой человек, второй фактор заведён, system_admin "
        "утверждён чтением посеянного служебного аккаунта под предъявителем уровня «2»")
    return {"cloudSupervisorEmail": email, "cloudSupervisorPassword": password,
            "cloudSupervisorTotpSecret": secret}


# ─────────────────────────── волна церемонии ─────────────────────────────────


TOTP_STEP_S = 30
TOTP_DIGITS = 6
SECOND_FACTOR_FORM = "second-factor"
ENROLL = "/iam/v1/auth/second-factor/enroll"
CONFIRM = "/iam/v1/auth/second-factor/confirm"


def totp(secret_b32: str, step: int) -> str:
    """Код по времени RFC 6238: HMAC-SHA1, шесть цифр, шаг 30 с (Ф12-08)."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    mac = hmac.new(key, step.to_bytes(8, "big"), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    value = (int.from_bytes(mac[off:off + 4], "big") & 0x7FFFFFFF) % 10 ** TOTP_DIGITS
    return str(value).zfill(TOTP_DIGITS)


def token_claims(token: str) -> dict:
    """Состав выданного токена — без проверки подписи: подпись проверяет фронт,
    которому токен предъявляется (`assert_human`), а здесь читается только то,
    что выдача назначила."""
    parts = token.split(".")
    if len(parts) != 3:
        raise Finding("выданный токен — не JWT из трёх частей: уровень и субъект "
                      "прочесть не из чего")
    try:
        raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        claims = json.loads(raw)
    except (ValueError, json.JSONDecodeError):
        raise Finding("состав выданного токена не разбирается") from None
    if not isinstance(claims, dict):
        raise Finding("состав выданного токена — не объект")
    return claims


def new_human(lane, mailbox, email: str, password: str,
              sleep=time.sleep) -> tuple[str, str]:
    """Человек заводится глаголами полосы: регистрация → подтверждение адреса
    кодом письма → вход. Возвращает (носитель сессии уровня «1», id человека).

    Письмо регистрации ставится тем же исходом глагола, а в приёмник приходит
    позже ответа: его ЖДУТ здесь, а не просят второе. Второе письмо раньше
    интервала Р9 служба отвергает (`429`), и посев, прочитавший приёмник один
    раз, падал бы по жребию доставки. Форма — та же, что у полосы входа
    (`seed_login_lane.seed`)."""
    lane_seed.register(lane, email, password)
    own_seed.await_code(mailbox, email, 0, sleep)
    first = lane_seed.login(lane, email, password)
    if first is None:
        raise Finding("вход сразу после регистрации отвергнут (401) — человек, "
                      "которого продукт только что завёл, не входит своим паролем")
    if not first["verified"]:
        lane_seed.verify_address(lane, mailbox, email, first["bearer"], sleep)
    return human_session(lane, email, password)


def level2_session(lane, session: str) -> str:
    """Второй фактор: заведение → подтверждение кодом по времени. Подтверждение
    перевыпускает сессию уровнем «2» (Ф12-02) — её носитель и возвращается."""
    return enroll_second_factor(lane, session)[0]


def enroll_second_factor(lane, session: str) -> tuple[str, str]:
    """Заведение и подтверждение второго фактора: (носитель сессии «2», секрет).

    Секрет нужен тому, кто входит этим человеком позже со вторым фактором
    (надзор облака стенда чарта); волне — только носитель (`level2_session`)."""
    raised, secret, _ = enroll_second_factor_with_codes(lane, session)
    return raised, secret


def enroll_second_factor_with_codes(lane, session: str) -> tuple[str, str, list[str]]:
    """То же заведение, и сверх того — запасные коды, которые подтверждение
    показывает один раз (Ф12-02): (носитель сессии «2», секрет, коды).

    Коды нужны тому, кто снимает фактор глаголом продукта (Ф12-28) без второго
    шага кода по времени: код подтверждения того же шага повтором не годится.
    Пустой перечень здесь не находка — её называет тот, кому коды нужны."""
    token, ctx = form_token(lane, SECOND_FACTOR_FORM, {"kaname_session": session})
    cookies = {"kaname_form": ctx, "kaname_session": session}
    code, _, text = lane.ask("POST", ENROLL, body={"csrfToken": token}, cookies=cookies)
    if code != 200:
        raise Finding(f"заведение второго фактора: ждали 200, получили {code} "
                      f"({message_of(text)!r})")
    try:
        secret = json.loads(text or "{}").get("secret") or ""
    except json.JSONDecodeError:
        secret = ""
    if not isinstance(secret, str) or not secret:
        raise Finding("заведение второго фактора ответило 200 без секрета — "
                      "кода по времени вычислить не из чего")
    code, sc, text = lane.ask("POST", CONFIRM,
                              body={"code": totp(secret, int(time.time()) // TOTP_STEP_S),
                                    "csrfToken": token},
                              cookies=cookies)
    if code != 200:
        raise Finding(f"подтверждение второго фактора кодом по времени: ждали 200, "
                      f"получили {code} ({message_of(text)!r})")
    try:
        level = (json.loads(text or "{}").get("session") or {}).get("assuranceLevel")
    except (json.JSONDecodeError, AttributeError):
        level = None
    raised = cookie_value(sc, "kaname_session")
    if level != "2" or not raised:
        raise Finding(f"подтверждение второго фактора: уровень сессии {level!r} и "
                      f"носитель {'перевыпущен' if raised else 'НЕ перевыпущен'} — "
                      f"уровня «2» подтверждение не дало (Ф12-02)")
    try:
        codes = json.loads(text or "{}").get("backupCodes") or []
    except (json.JSONDecodeError, AttributeError):
        codes = []
    return raised, secret, [c for c in codes if isinstance(c, str) and c] if isinstance(codes, list) else []


def ceremony_bearer(stand, client: tuple[str, str], session: str, user: str,
                    level: str) -> tuple[str, str]:
    """Церемония под сессией: код → обмен → приём фронтом. Уровень и субъект
    токена утверждаются по его составу. → (токен, почта по фронту)."""
    cid, csec = client
    code, verifier = authorize(stand, cid, REDIRECT, session)
    token = exchange(stand, cid, csec, code, verifier, REDIRECT)
    claims = token_claims(token)
    if str(claims.get("acr")) != level:
        raise Finding(f"церемония под сессией уровня «{level}» выдала токен уровня "
                      f"{claims.get('acr')!r} — уровень токена обязан быть уровнем сессии")
    if claims.get("sub") != user or claims.get("kaname_principal_type") != "user":
        raise Finding("церемония выдала токен не того субъекта либо не человеку")
    return token, assert_human(stand, token, user)


def seed_failclosed(stand, lane, http, mailbox, suffix: str, domain: str,
                    sleep=time.sleep) -> dict:
    """Готовит одного владельца перед волной свёртки базы."""
    boot, principal = bootstrap(stand)
    client = create_confidential(stand, principal, f"ceremony-failclosed-{suffix}", [REDIRECT])
    email = f"ceremony-failclosed-{suffix}@{domain}"
    session, user = new_human(lane, mailbox, email, secrets.token_urlsafe(24), sleep)
    token, _ = ceremony_bearer(stand, client, session, user, "1")
    tenant = own_seed.resolve_tenant(http, stand.own, boot, email)
    if tenant["userId"] != user:
        raise Finding("личный аккаунт найден у другого человека, чем вошедший")
    account_id = tenant["accountId"]
    code, account = http.json_ask(f"{stand.own}/iam/v1/accounts/{account_id}", token=token)
    if code != 200:
        raise Finding(f"контроль до свёртки: чтение личного аккаунта человеком "
                      f"ответило {code}, ждали 200")
    if (not isinstance(account, dict) or account.get("id") != account_id
            or account.get("ownerUserId") != user):
        raise Finding("контроль до свёртки: ответ не подтвердил id личного аккаунта и его владельца")
    say("  ok   до свёртки базы человек уровня «1» прочитал свой аккаунт (200)")
    return {"jwtHumanCeremony": token, "ceremonyAccountId": account_id}


def slot_slug(slot: str) -> str:
    """Слот → часть адреса почты: `AccRdDerive` → `acc-rd-derive`."""
    out = []
    for ch in slot:
        if ch.isupper() and out:
            out.append("-")
        out.append(ch.lower())
    return "".join(out)


def revoked_binding(http, public, token, bid, *, audit_reader=None):
    """Public soft revoke: completed operation AND the same retained audit row."""
    code, before = http.json_ask(f"{public}/iam/v1/accessBindings/{bid}", token=token)
    if code != 200 or before.get("id") != bid or before.get("status") != "ACTIVE":
        raise Finding("Esc revoke target is not a visible ACTIVE binding")
    response = own_seed.post_operation(http, public, token,
                                       f"/iam/v1/accessBindings/{bid}:revoke", {}, "Esc public soft revoke")
    # The last owner loses v_get on the binding as part of this Revoke.
    # Only the audit read uses the independent administrator. The caller
    # still performs the mutation and awaits its own operation.
    url = f"{public}/iam/v1/accessBindings/{bid}"
    code, retained = http.json_ask(url, token=token if audit_reader is None else audit_reader)
    if ((response.get("id") and (response["id"] != bid or response.get("status") != "REVOKED"))
            or code != 200 or retained.get("id") != bid
            or retained.get("status") != "REVOKED" or not retained.get("revokedAt")):
        raise Finding("Esc soft revoke did not retain the same REVOKED audit row")
    if audit_reader is not None:
        code, hidden = http.json_ask(url, token=token)
        if (code, hidden.get("code")) not in ((403, 7), (404, 5)) or hidden.get("id"):
            raise Finding("Esc former owner still reads the revoked owner binding")
    say("  ok   Esc public soft revoke: operation done; same binding retained REVOKED")


def delete_revoked_binding(http, public, token, bid):
    # Сначала та же учётка видит строку: прежний 403 не доказывает удаление.
    code, before = http.json_ask(f"{public}/iam/v1/accessBindings/{bid}", token=token)
    if code != 200 or before.get("id") != bid or before.get("status") != "REVOKED":
        raise Finding("Esc delete target is not the visible REVOKED binding")
    code, operation = http.json_ask(f"{public}/iam/v1/accessBindings/{bid}",
                                    method="DELETE", token=token)
    if code != 200 or not operation.get("id"):
        raise Finding("Esc public hard deletion was refused")
    own_seed.await_operation(http, public, token, operation["id"])
    code, after = http.json_ask(f"{public}/iam/v1/accessBindings/{bid}", token=token)
    # Публичный Get намеренно скрывает отсутствие (get.go): существующий кейс жёсткого удаления
    # IAM-ACB-RD-DL-HARD-OK имеет тот же контракт 403/404.
    if (code, after.get("code")) not in ((403, 7), (404, 5)):
        raise Finding("Esc binding still readable after completed hard deletion")
    say("  ok   Esc public hard delete: visible before; operation done; Get gone")


def prove_soft_revoke_rights(http, public, boot, account, suffix):
    """Independent non-owner subjects: only one of two identical grants is revoked."""
    role = own_seed.builtin_role_id(http, public, boot, "iam.account.view")
    subjects = [own_seed.make_service_account(http, public, boot, account,
                "ceremony-revoke-" + label, suffix, "Esc revoke control " + label)
                for label in ("subject", "twin")]
    if subjects[0] == subjects[1]:
        raise Finding("Esc revoke controls share a subject")

    def checks(expected):
        for subject, allowed in zip(subjects, expected):
            code, result = http.json_ask(public + "/iam/v1/authorize:check", method="POST", token=boot,
                body={"subject": "service_account:" + subject, "resource": {"type": "account", "id": account},
                      "action": "iam.accounts.get", "requiredRelation": "v_get"})
            if code != 200 or result.get("allowed", False) is not allowed:
                raise Finding("Esc soft revoke binding-derived right or lawful twin disagrees")

    checks((False, False))
    bindings = [own_seed.grant_role(http, public, boot, subject, role, "iam.account", account)
                for subject in subjects]
    checks((True, True))
    revoked_binding(http, public, boot, bindings[0])
    checks((False, True))
    say("  ok   Esc soft revoke rights: two fresh SA denied then allowed; revoked SA denied; lawful twin allowed")
    delete_revoked_binding(http, public, boot, bindings[0])
    revoked_binding(http, public, boot, bindings[1])
    delete_revoked_binding(http, public, boot, bindings[1])


def seed_wave(stand, lane, http, mailbox, suffix: str, domain: str,
              sleep=time.sleep) -> dict:
    """Волна церемонии: клиенты, люди и их предъявители обоих уровней. `sleep` —
    паузы ожидания письма; самопроверка подаёт часы подставного мира."""
    boot, principal = bootstrap(stand)
    say("  ok   машинный system_admin выкован чеканкой и принят фронтом")
    cid, csec = create_confidential(stand, principal, f"ceremony-a-{suffix}",
                                    [REDIRECT, REDIRECT_ALT])
    oid, osec = create_confidential(stand, principal, f"ceremony-b-{suffix}", [REDIRECT])
    say("  ok   два конфиденциальных клиента заведены глаголом Create (способ секретом)")
    client = (cid, csec)
    values = {"iamRegistryTokenBaseUrl": stand.issuance, "ownRestBaseUrl": stand.own,
              "oauthClientId": cid, "oauthClientSecret": csec,
              "oauthRedirectUri": REDIRECT, "oauthRedirectUriAlt": REDIRECT_ALT,
              "oauthOtherClientId": oid, "oauthOtherClientSecret": osec}
    people: dict[str, str] = {}

    def person(tag: str, email: str = "") -> tuple[str, str, str]:
        email = email or f"ceremony-{tag}-{suffix}@{domain}"
        session, user = new_human(lane, mailbox, email, secrets.token_urlsafe(24), sleep)
        if user in people.values():
            raise Finding(f"человек «{tag}» получил идентификатор уже заведённого — "
                          f"слоты волны перестали быть разными людьми")
        people[tag] = user
        return email, session, user

    email, s1, user = person("main")
    l1, shown = ceremony_bearer(stand, client, s1, user, "1")
    l2, _ = ceremony_bearer(stand, client, level2_session(lane, s1), user, "2")
    tenant = own_seed.resolve_tenant(http, stand.own, boot, email)
    if tenant["userId"] != user:
        raise Finding("личный аккаунт найден у другого человека, чем вошедший")
    values.update({"jwtHumanCeremony": l1, "jwtHumanCeremonyStepUp": l2,
                   "ceremonyUserId": user, "ceremonyEmail": shown or email,
                   "ceremonyAccountId": tenant["accountId"]})
    say("  ok   человек церемонии: предъявители уровней «1» и «2», личный аккаунт")

    group_email, group_session, group_user = person("group")
    group_token, _ = ceremony_bearer(stand, client, group_session, group_user, "1")
    values.update({"jwtHumanGroupCeremony": group_token, "ceremonyGroupUserId": group_user,
                   "ceremonyGroupEmail": group_email})
    for identifier, credential in own_seed.require_pairings().HUMAN_PRINCIPAL_PAIRINGS.items():
        if token_claims(values[credential]).get("sub") != values[identifier]:
            raise Finding("групповой предъявитель церемонии не соответствует своему человеку")

    _, sn, nob = person("nobind")
    values["jwtHumanCeremonyNoBindings"], _ = ceremony_bearer(stand, client, sn, nob, "1")
    values["ceremonyNoBindingsUserId"] = nob
    say("  ok   второй человек — без выдач на арендаторах посева")

    _, esc_session, esc_user = person("esc")
    values["jwtHumanEsc"], _ = ceremony_bearer(stand, client, esc_session, esc_user, "1")
    values["jwtHumanEscStepUp"], _ = ceremony_bearer(
        stand, client, level2_session(lane, esc_session), esc_user, "2")
    values["humanEscUserId"] = esc_user
    # Регистрация создаёт защищённую привязку владельца в личном аккаунте.
    # S2 требует полностью пустой ListBySubject, а не фильтр аккаунта A.
    # Доказываем мягкий отзыв, затем жёстко удаляем эти временные строки фикстуры.
    # Account.ownerUserId — сохранённое поле владения, а не действующая выдача прав.
    code, bindings = http.json_ask(
        f"{stand.own}/iam/v1/accessBindings:listBySubject?subjectType=user&subjectId={esc_user}&pageSize=1000",
        token=boot)
    if code != 200 or bindings.get("nextPageToken"):
        raise Finding("Esc initial bindings could not be completely enumerated")
    initial = bindings.get("accessBindings", [])
    accounts = {binding.get("scopeId") for binding in initial if binding.get("scopeType") == "iam.account"}
    if len(accounts) != 1 or not all(binding.get("subjectId") == esc_user for binding in initial):
        raise Finding("Esc initial bindings do not identify its personal account")
    account = accounts.pop()
    values["ceremonyEscAccountId"] = account
    owner_bindings = [binding for binding in initial if binding.get("scopeType") == "iam.account"]
    project_bindings = [binding for binding in initial if binding.get("scopeType") == "iam.project"]
    if len(owner_bindings) != 1 or len(project_bindings) + 1 != len(initial):
        raise Finding("Esc initial binding scopes do not identify one owner binding and its projects")
    # Явный порядок жизненного цикла: сначала права проекта, владелец аккаунта последним. Порядок списка
    # не является источником истины; после Revoke владельца у H нет полномочий удаления.
    ordered = sorted(project_bindings, key=lambda binding: binding.get("id", "")) + owner_bindings
    owner_bid = owner_bindings[0].get("id")
    human = values["jwtHumanEscStepUp"]

    def account_owner():
        code, current = http.json_ask(f"{stand.own}/iam/v1/accounts/{account}", token=boot)
        if code != 200 or current.get("ownerUserId") != esc_user:
            raise Finding("Esc persisted Account.ownerUserId was not preserved")

    def owner_rights(expected):
        for kind, resource_id, relations in (
                ("account", account, ("owner", "admin", "v_get", "v_update", "v_delete")),
                ("iam_access_binding", owner_bid, ("v_get", "v_delete"))):
            for relation in relations:
                code, result = http.json_ask(stand.own + "/iam/v1/authorize:check",
                    method="POST", token=boot, body={"subject": "user:" + esc_user,
                        "resource": {"type": kind, "id": resource_id},
                        "action": "iam.accounts.get" if kind == "account" else "iam.accessBindings.get",
                        "requiredRelation": relation})
                if code != 200 or result.get("allowed") is not expected:
                    raise Finding("Esc owner binding effective right disagrees: " + kind + ":" + relation)
        say("  ok   Esc owner binding: seven effective rights " + ("present" if expected else "absent"))

    account_owner()
    owner_rights(True)
    prove_soft_revoke_rights(http, stand.own, boot, account, suffix)
    # Снимаем все защиты, пока H ещё владеет аккаунтом; никакое изменение после
    # его отзыва прав у себя не вправе считать ownerUserId полномочием владельца.
    for binding in ordered:
        bid = binding.get("id") or ""
        if not bid:
            raise Finding("Esc initial binding has no id")
        if binding.get("deletionProtection"):
            code, op = http.json_ask(
                f"{stand.own}/iam/v1/accessBindings/{bid}", method="PATCH", token=human,
                body={"updateMask": "deletionProtection", "deletionProtection": False})
            if code != 200 or not op.get("id"):
                raise Finding("Esc owner binding protection could not be cleared by its owner")
            own_seed.await_operation(http, stand.own, human, op["id"])
    for binding in ordered:
        revoked_binding(http, stand.own, human, binding["id"],
                        audit_reader=boot if binding["id"] == owner_bid else None)
    # Все семь проверок идут после завершённого Revoke владельца, до первого
    # жёсткого удаления привязки. Сохранённое поле владельца переживает потерю прав.
    owner_rights(False)
    account_owner()
    for binding in ordered:
        delete_revoked_binding(http, stand.own, boot, binding["id"])
    account_owner()
    code, bindings = http.json_ask(
        f"{stand.own}/iam/v1/accessBindings:listBySubject?subjectType=user&subjectId={esc_user}&pageSize=1000",
        token=human)
    if code != 200 or bindings.get("accessBindings") != [] or bindings.get("nextPageToken"):
        raise Finding("Esc ListBySubject is not empty after public hard deletion")

    values["ceremonyInviteeEmail"], _, values["ceremonyInviteeUserId"] = person("invitee")
    say("  ok   человек для приглашения — адрес подтверждён, выдач нет")

    for slot in ADMISSION_SLOTS:
        _, ss, su = person(slot_slug(slot))
        k1, k2, kid = slot_keys(slot)
        values[k1], _ = ceremony_bearer(stand, client, ss, su, "1")
        values[k2], _ = ceremony_bearer(stand, client, level2_session(lane, ss), su, "2")
        values[kid] = su
    say(f"  ok   слоты заведения аккаунта: {len(ADMISSION_SLOTS)} людей, у каждого "
        f"предъявители уровней «1» и «2»")
    for slot in LEAVE_SLOTS:
        _, ss, su = person(slot_slug(slot))
        k1, k2, kid = slot_keys(slot)
        values[k1], _ = ceremony_bearer(stand, client, ss, su, "1")
        values[k2], _ = ceremony_bearer(stand, client, level2_session(lane, ss), su, "2")
        values[kid] = su
    say(f"  ok   слоты уходящего арендатора: {len(LEAVE_SLOTS)} людей, у каждого "
        f"предъявители уровней «1» и «2»")
    cap_admin = None
    for slot in ADMIN_SLOTS:
        se, ss, su = person(slot_slug(slot))
        grant_cluster_admin(stand, principal, su)
        k1, k2, kid = slot_keys(slot)
        values[k1], _ = ceremony_bearer(stand, client, ss, su, "1")
        values[k2], _ = ceremony_bearer(stand, client, level2_session(lane, ss), su, "2")
        values[kid] = su
        prove_cluster_admin(stand, http, values[k1], su, sleep)
        if slot == "CapAdmin":
            cap_admin = (se, values[k2], su)
    say(f"  ok   слоты администраторов облака: {len(ADMIN_SLOTS)} людей, выдача "
        f"system_admin утверждена чтением посеянного служебного аккаунта")
    values.update(seed_cap(
        stand, lane, http, mailbox, person,
        lambda sess, who, level: ceremony_bearer(stand, client, sess, who, level)[0],
        boot, cap_admin, domain, suffix, people_ids=tuple(people.values()), sleep=sleep))
    say(f"  ok   людей заведено {len(people)}, все разные")
    return values


BASE_KEYS = MINTED_ADDRESSES + MINTED_CLIENTS + MINTED_CEREMONY + MINTED_SUPERVISOR
FAILCLOSED_KEYS = ("jwtHumanCeremony", "ceremonyAccountId")


def env_patch(values: dict, keys: tuple[str, ...] = BASE_KEYS) -> dict:
    """ЧИСТАЯ функция — что уезжает в окружение; её судит самопроверка."""
    return {k: values[k] for k in keys}


def credentials() -> tuple[str, str]:
    email, password = os.environ.get(ENV_EMAIL, ""), os.environ.get(ENV_PASSWORD, "")
    if not email or not password:
        raise Unmet(f"стенд не передал человека: {ENV_EMAIL} и {ENV_PASSWORD} обязаны быть "
                    f"непусты (их выносит из Secret стенда `stand-chart.sh seed-ceremony`)")
    return email, password


def run(args: argparse.Namespace) -> int:
    for name in ("lane_url", "issuance_url", "own_url", "grpc_addr", "pki"):
        if not getattr(args, name):
            raise Unmet(f"не назван --{name.replace('_', '-')} — поверхности, которую сеять, нет")
    # Людей, которых посев заводит сам, подтверждает код из письма.
    if not args.mailbox_url:
        raise Unmet("не назван --mailbox-url — код подтверждения адреса заводимых "
                    "людей читать неоткуда")
    pki = pathlib.Path(args.pki)
    env_file = pathlib.Path(args.env_file)
    stand = Surfaces(pki, args.grpc_addr, args.issuance_url, args.own_url, ROOT / "proto",
                     present_service_leaf=args.wave or args.failclosed, verify_grpc=getattr(args, "verify_grpc", False))
    # Полоса — тем же клиентом, что у посева полосы входа, и с ТЕМ ЖЕ адресом
    # источника: оба — посевы, а не наборы, и окно частоты наборов они не трогают.
    lane = LaneHttp(args.lane_url, pki)

    if args.failclosed:
        values = seed_failclosed(stand, lane, own_seed.Http(pki), own_seed.Mailbox(args.mailbox_url),
                                 secrets.token_hex(4), args.email_domain)
        keys = FAILCLOSED_KEYS
    elif args.wave:
        values = seed_wave(stand, lane, own_seed.Http(pki), own_seed.Mailbox(args.mailbox_url),
                           secrets.token_hex(4), args.email_domain)
        keys = WAVE_KEYS
        # Аккаунт A — результат машинного посева, а не личный аккаунт человека церемонии.
        env_values = {item["key"]: item.get("value", "")
                      for item in json.loads(env_file.read_text())["values"]}
        account_a = env_values.get("accountAId", "")
        if not account_a:
            raise Unmet("машинный посев не передал accountAId для групповой фикстуры")
        group_boot, _ = bootstrap(stand)
        own_seed.active_group_account_member(own_seed.Http(pki), stand.own, group_boot,
                                            account_a, values["ceremonyGroupEmail"],
                                            values["ceremonyGroupUserId"])
    else:
        email, password = credentials()
        values = seed(stand, lane, email, password, secrets.token_hex(4),
                      http=own_seed.Http(pki), mailbox=own_seed.Mailbox(args.mailbox_url),
                      domain=args.email_domain)
        keys = BASE_KEYS
    patch = env_patch(values, keys)
    replaced = write_env(patch, env_file, pathlib.Path(args.env_template))
    say(f"посев церемонии: ключей записано {len(patch)} (заменено {replaced}) в {env_file}")
    return 0


# ─────────────────────────── самопроверка ────────────────────────────────────

_SELF: list[str] = []


def _c(label: str, ok: bool, detail: str = "") -> None:
    print(f"  {'ok  ' if ok else 'ПРОВАЛ'} {label}" + ("" if ok else f" — {detail}"))
    if not ok:
        _SELF.append(label)


class _FakeStand:
    """Подставной стенд: законный мир, в котором каждая инъекция меняет ОДИН факт."""

    issuance, own = "https://127.0.0.1:1", "https://127.0.0.1:2"
    BOOT_TOKEN, BOOT_PRINCIPAL = "boot", "svaboot"

    def __init__(self, **inject):
        self.inj = inject
        self.clients: dict[str, tuple[str, list[str]]] = {}
        self.codes: dict[str, str] = {}

    def mint(self):
        if self.inj.get("mint_down"):
            raise Unmet("127.0.0.1:3 недостижим: connection refused")
        return {"accessToken": self.BOOT_TOKEN, "principalId": self.BOOT_PRINCIPAL}

    def create_client(self, principal, name, redirects):
        n = len(self.clients) + 1
        method = self.inj.get("method", SECRET_METHOD)
        secret = "" if self.inj.get("no_secret") else f"sec{n}"
        self.clients[f"oic{n}"] = (secret, list(redirects))
        op = {"done": not self.inj.get("not_done"), "response": {
            "interactiveClient": {"clientId": f"oic{n}", "tokenEndpointAuthMethod": method,
                                  "redirectUris": list(redirects)},
            "clientSecret": secret}}
        if self.inj.get("op_error"):
            op = {"done": True, "error": {"code": 6, "message": "already exists"}}
        return 0, json.dumps(op)

    def http(self, url, *, method="GET", headers=None, form=None):
        headers = headers or {}
        if url.startswith(self.own + "/iam/v1/accounts"):
            ok = headers.get("Authorization") == "Bearer " + self.BOOT_TOKEN and not self.inj.get("boot_refused")
            return (200, {}, '{"accounts":[]}') if ok else (401, {}, '{"message":"unauth"}')
        if url.startswith(self.issuance + "/iam/v1/authorize"):
            q = urllib.parse.parse_qs(url.split("?", 1)[1])
            if self.inj.get("no_redirect"):
                return 400, {}, '{"message":"invalid_request"}'
            code = "code1"
            self.codes[code] = q["client_id"][0]
            state = "wrong" if self.inj.get("state_changed") else q["state"][0]
            loc = f"{q['redirect_uri'][0]}?code={code}&state={state}"
            return 302, {"Location": loc}, ""
        if url == self.issuance + "/iam/v1/token":
            raw = base64.b64decode(headers["Authorization"].split()[1]).decode()
            cid, sec = (urllib.parse.unquote(x) for x in raw.split(":", 1))
            if self.inj.get("exchange_refused") or self.clients.get(cid, ("",))[0] != sec:
                return 401, {}, '{"error":"invalid_client"}'
            return 200, {}, '{"access_token":"human"}'
        if url == self.own + "/iam/v1/me":
            if self.inj.get("me_refused"):
                return 401, {}, '{"message":"unauthenticated"}'
            uid = "usrother" if self.inj.get("other_subject") else "usrhuman"
            return 200, {}, json.dumps({"subject": "user:" + uid, "userId": uid,
                                        "email": "h@stand.invalid"})
        return 404, {}, "{}"


class _FakeLane:
    def __init__(self, login_code=200):
        self.login_code = login_code

    def ask(self, method, path, body=None, cookies=None):
        if path.startswith("/iam/v1/auth/csrf"):
            return 200, ["kaname_form=ctx; Path=/"], '{"csrfToken":"t"}'
        if path == "/iam/v1/auth/login":
            if self.login_code != 200:
                return self.login_code, [], '{"message":"credentials are not accepted"}'
            return 200, ["kaname_session=s; Path=/"], '{"user":{"id":"usrhuman"}}'
        return 404, [], "{}"


def _outcome(fn) -> tuple[str, str]:
    try:
        return "ok", json.dumps(fn())
    except FINDINGS as e:
        return "finding", str(e)
    except Unmet as e:
        return "unmet", str(e)


# ─── подставной мир волны: полоса, приёмник писем, стенд и фронт одной памятью ─


def _fake_jwt(claims: dict) -> str:
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return "e30." + body + ".sig"


class _WaveWorld:
    """Законный мир волны: люди заводятся регистрацией, адрес подтверждается кодом
    письма, второй фактор — кодом по времени; уровень сессии уезжает в токен.
    Каждая инъекция меняет ОДИН факт.

    ПИСЬМО — НЕ СИНХРОННО, И ВТОРОЕ РАНЬШЕ ИНТЕРВАЛА НЕ ВЫДАЁТСЯ, как на стенде.
    Служба сдаёт письмо узлу после ответа глагола, и в приёмнике оно появляется
    позже (`letter_lag` секунд часов мира; по умолчанию — меньше одного шага
    опроса письма, законно — любое в пределах бюджета ожидания). Запрос письма раньше `RESEND_S` после предыдущего отвечает
    `429 too many attempts; try again later` (Р9, kaname#456; величина — та, что
    ставит стенд: `stand-own.sh`, VERIFICATION_RESEND_INTERVAL). Мир, кладущий
    письмо в тот же миг, снисходительнее продукта: посев, просящий второе письмо
    раньше срока, проходил бы здесь и падал бы на стенде по жребию доставки.
    Часы — свои (`sleep` двигает `now`): ожидание по ним не стоит настоящего
    времени и не зависит от него."""

    SECRET = "JBSWY3DPEHPK3PXP"
    RESEND_S = 60

    def __init__(self, **inject):
        self.inj = inject
        self.now = 0.0
        self.lag = float(inject.get("letter_lag", 1))
        self.people: dict[str, dict] = {}
        self.letters: dict[str, list[tuple[float, str]]] = {}
        self.sent_at: dict[str, float] = {}
        self.requests = 0
        self.codes: dict[str, tuple[str, str]] = {}
        self.admins: set[str] = set()
        self.ops: dict[str, dict] = {}
        self.esc_bindings: dict[str, dict] = {}
        self.esc_subjects: set[str] = set()
        self.base = _FakeStand()
        self.issuance, self.own = self.base.issuance, self.base.own

    # часы мира
    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def _send(self, email: str) -> None:
        self.sent_at[email] = self.now
        if not self.inj.get("no_letter"):
            self.letters.setdefault(email, []).append(
                (self.now + self.lag, "Код подтверждения:\n4242\n"))

    # полоса
    def _uid(self, n: int) -> str:
        return "usr" + ("same" if self.inj.get("same_id") and n > 1 else f"{n:04d}")

    def ask(self, method, path, body=None, cookies=None):
        cookies = cookies or {}
        sess = cookies.get("kaname_session", "")
        if path.startswith("/iam/v1/auth/csrf"):
            return 200, ["kaname_form=ctx; Path=/"], '{"csrfToken":"t"}'
        if path == "/iam/v1/auth/register":
            # Приглашённый адрес регистрация АКТИВИРУЕТ: строка та же, имя
            # приглашения сохраняется (пустое имя активации прежнего не трогает).
            prior = self.people.get(body["email"])
            uid = prior["id"] if prior else self._uid(len(self.people) + 1)
            self.people[body["email"]] = {"id": uid, "pw": body["password"], "verified": False,
                                          "name": (prior or {}).get("name", "")}
            self._send(body["email"])
            return 200, [f"kaname_session=s1-{uid}; Path=/"], "{}"
        if path == "/iam/v1/auth/login":
            who = self.people.get(body["email"])
            if not who or who["pw"] != body["password"]:
                return 401, [], '{"message":"credentials are not accepted"}'
            return 200, [f"kaname_session=s1-{who['id']}; Path=/"], json.dumps(
                {"user": {"id": who["id"]}, "session": {"emailVerified": who["verified"]}})
        if path == "/iam/v1/auth/verify-email":
            self.requests += 1
            email = next(e for e, w in self.people.items() if sess.endswith("-" + w["id"]))
            if self.now - self.sent_at[email] < self.RESEND_S:
                return 429, [], '{"message":"too many attempts; try again later"}'
            self._send(email)
            return 200, [], "{}"
        if path == "/iam/v1/auth/verify-email/confirm":
            for who in self.people.values():
                if sess.endswith("-" + who["id"]) and body.get("code") == "4242":
                    who["verified"] = True
                    return 200, [], '{"session":{"emailVerified":true}}'
            return 401, [], '{"message":"authentication failed"}'
        if path == ENROLL:
            if self.inj.get("no_secret"):
                return 200, [], '{"otpauthUri":"otpauth://totp/x"}'
            return 200, [], json.dumps({"secret": self.SECRET, "expiresAt": "2099-01-01T00:00:00Z"})
        if path == CONFIRM:
            step = int(time.time()) // TOTP_STEP_S
            if body.get("code") not in {totp(self.SECRET, step + d) for d in (-1, 0, 1)}:
                return 401, [], '{"message":"authentication failed"}'
            level = "1" if self.inj.get("confirm_level_1") else "2"
            return 200, [f"kaname_session=s{level}-{sess.split('-', 1)[1]}; Path=/"], json.dumps(
                {"session": {"assuranceLevel": level}, "backupCodes": ["A"] * 10})
        return 404, [], "{}"

    # приёмник писем
    def mailbox_letters(self, to):
        return [text for at, text in self.letters.get(to, []) if at <= self.now]

    # стенд: чеканка и клиенты — законные, у подставного стенда базового режима
    def mint(self):
        return self.base.mint()

    def create_client(self, principal, name, redirects):
        return self.base.create_client(principal, name, redirects)

    def grant_admin(self, principal, user):
        if self.inj.get("grant_refused"):
            return 1, "ERROR: Code: PermissionDenied Message: permission denied"
        if not self.inj.get("grant_invisible"):
            self.admins.add(user)
        return 0, json.dumps({"done": True, "response": {"subjectId": user}})

    def http(self, url, *, method="GET", headers=None, form=None):
        headers = headers or {}
        if url.startswith(self.issuance + "/iam/v1/authorize"):
            q = urllib.parse.parse_qs(url.split("?", 1)[1])
            sess = headers.get("Cookie", "").split("kaname_session=", 1)[-1]
            level, uid = sess.split("-", 1)[0][1:], sess.split("-", 1)[1]
            code = f"code{len(self.codes) + 1}"
            self.codes[code] = (uid, level)
            return 302, {"Location": f"{q['redirect_uri'][0]}?code={code}&state={q['state'][0]}"}, ""
        if url == self.issuance + "/iam/v1/token":
            uid, level = self.codes.pop(form["code"])
            if self.inj.get("acr_stuck"):
                level = "1"
            return 200, {}, json.dumps({"access_token": _fake_jwt(
                {"acr": level, "sub": uid, "kaname_principal_type": "user"})})
        if url == self.own + "/iam/v1/me":
            claims = token_claims(headers["Authorization"].split()[1])
            email = next(e for e, w in self.people.items() if w["id"] == claims["sub"])
            return 200, {}, json.dumps({"subject": "user:" + claims["sub"],
                                        "userId": claims["sub"], "email": email})
        return self.base.http(url, method=method, headers=headers, form=form)

    # фронт под бутстрапом (перечни для разрешения арендатора)
    def json_ask(self, url, **kw):
        if "/iam/v1/accessBindings?" in url:
            params = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            if (kw.get("token") != self.base.BOOT_TOKEN or kw.get("method", "GET") != "GET"
                    or params != {"filter": ['role="rolaccountview"'], "pageSize": ["100"]}):
                return 400, {"code": 3}
            return 200, {"accessBindings": [dict(row) for row in self.esc_bindings.values()
                                            if row.get("roleId") == "rolaccountview"]}
        if "/iam/v1/accessBindings:listBySubject?" in url:
            uid = url.split("subjectId=", 1)[1].split("&", 1)[0]
            if uid not in self.esc_subjects:
                self.esc_subjects.add(uid)
                bid = "acb" + uid[3:]
                self.esc_bindings[bid] = {"id": bid, "subjectId": uid, "subjectType": "user",
                    "scopeType": "iam.account", "scopeId": "acc" + uid[3:],
                    "status": "ACTIVE", "deletionProtection": True}
                self.esc_bindings[bid + "project"] = {"id": bid + "project", "subjectId": uid,
                    "subjectType": "user", "scopeType": "iam.project", "scopeId": "prj1",
                    "status": "ACTIVE", "deletionProtection": True}
            return 200, {"accessBindings": [dict(b) for b in self.esc_bindings.values() if b["subjectId"] == uid]}
        if url.endswith("/iam/v1/roles?pageSize=1000"):
            return 200, {"roles": [{"id": "rolaccountview", "name": "iam.account.view"}]}
        if url.endswith("/iam/v1/authorize:check"):
            body = kw["body"]
            subject = body["subject"].split(":", 1)[1]
            resource = body["resource"]
            resource_id = resource["id"]
            if resource["type"] == "iam_access_binding":
                resource_id = self.esc_bindings.get(resource_id, {}).get("scopeId")
            allowed = any(b["subjectId"] == subject and b["scopeId"] == resource_id
                          and (b["status"] == "ACTIVE" or self.inj.get("esc_revoke_right_stale"))
                          for b in self.esc_bindings.values())
            if self.inj.get("esc_lawful_twin_denied") and any(b["status"] == "REVOKED" for b in self.esc_bindings.values()):
                allowed = False
            return 200, {"allowed": allowed}
        if url.endswith("/iam/v1/accessBindings") and kw.get("method") == "POST":
            bid = "acbcontrol" + str(len(self.ops))
            row = dict(kw["body"], id=bid, status="ACTIVE", deletionProtection=False)
            self.esc_bindings[bid] = row
            op_id = f"iop{len(self.ops)}"
            self.ops[op_id] = dict(row)
            return 200, {"id": op_id}
        if "/iam/v1/accessBindings/" in url:
            if self.inj.get("esc_refused"):
                return 403, {"code": 7}
            bid = url.split("/accessBindings/", 1)[1].split(":", 1)[0]
            binding = self.esc_bindings.get(bid)
            if not binding:
                return 403, {"code": 7}
            method = kw.get("method", "GET")
            # Только точный токен, выпущенный этим дублёром, обозначает его bootstrap-учётку.
            # Все прочие токены по-прежнему проходят настоящий разбор; некорректный JWT не делает администратором.
            token = kw.get("token", "")
            sub = (self.base.BOOT_PRINCIPAL if token == self.base.BOOT_TOKEN
                   else token_claims(token).get("sub"))
            if sub in self.esc_subjects:
                owner_active = any(b["subjectId"] == sub and b["scopeType"] == "iam.account"
                                   and b["status"] == "ACTIVE" for b in self.esc_bindings.values())
                if not owner_active and (method != "GET" or not self.inj.get("esc_owner_still_reads")):
                    return 403, {"code": 7}
            elif (sub == self.base.BOOT_PRINCIPAL and method == "GET"
                  and binding["subjectId"] in self.esc_subjects and binding["scopeType"] == "iam.account"
                  and binding["status"] == "REVOKED" and self.inj.get("esc_audit_unreadable")):
                return 404, {"code": 5}
            if method == "GET":
                return 200, dict(binding)
            if method == "PATCH":
                binding["deletionProtection"] = False
            elif url.endswith(":revoke"):
                if binding.get("deletionProtection"):
                    return 400, {"code": 9}
                if not self.inj.get("esc_revoke_stale"):
                    binding.update(status="REVOKED", revokedAt="2026-10-30T00:00:00Z")
                if self.inj.get("esc_revoke_removes_row"):
                    self.esc_bindings.pop(bid)
            elif method == "DELETE":
                if binding.get("deletionProtection"):
                    return 400, {"code": 9}
                if not self.inj.get("esc_delete_stale"):
                    self.esc_bindings.pop(bid)
                if self.inj.get("esc_owner_lost"):
                    self.inj["esc_owner_removed"] = True
            else:
                return 404, {}
            op_id = f"iop{len(self.ops)}"
            self.ops[op_id] = dict(binding)
            return 200, {"id": op_id}
        if kw.get("method") == "POST" and url.endswith("/iam/v1/memberships"):
            body = kw["body"]
            uid = self._uid(len(self.people) + 1)
            name = "" if self.inj.get("target_name_lost") else body.get("displayName", "")
            self.people[body["email"]] = {"id": uid, "pw": None, "verified": False, "name": name}
            # Письмо приглашения — БЕЗ кода и ПЕРВЫМ в приёмнике: посев, читающий
            # «первое письмо» как письмо регистрации, спотыкался бы на нём.
            self.letters.setdefault(body["email"], []).append(
                (self.now, "Вас пригласили в аккаунт.\n"))
            op_id = f"iop{len(self.ops)}"
            self.ops[op_id] = {"accountId": body["accountId"], "userId": uid, "state": "PENDING"}
            return 200, {"id": op_id}
        if kw.get("method") == "POST" and url.endswith("/iam/v1/serviceAccounts"):
            self.ops[f"iop{len(self.ops)}"] = {**kw["body"], "id": f"sva{len(self.ops):017d}", "enabled": True}
            return 200, {"id": f"iop{len(self.ops) - 1}"}
        if "/operations/" in url:
            op_id = url.rsplit("/", 1)[1]
            if op_id not in self.ops:
                return 404, {}
            return 200, {"id": op_id, "done": True, "response": {"@type": "type.googleapis.com/google.protobuf.Empty", "value": {}}}
        if "/iam/v1/serviceAccounts?" in url:
            return 200, {"serviceAccounts": [r for r in self.ops.values() if r.get("id", "").startswith("sva")]}
        if "/iam/v1/users/" in url:
            uid = url.rsplit("/", 1)[1]
            who = next((w for w in self.people.values() if w["id"] == uid), None)
            return (200, {"id": uid, "displayName": who.get("name", "")}) if who else (404, {})
        # Инъекция `foreign_owner`: строка человека по адресу и её личный аккаунт —
        # у ДРУГОГО идентификатора, чем назвал вход.
        row = (lambda w: "usrforeign" if self.inj.get("foreign_owner") else w["id"])
        if "/iam/v1/users?" in url:
            users = [{"id": row(w), "email": e, "inviteStatus": "ACTIVE"}
                     for e, w in self.people.items()]
            return 200, {"users": users}
        if "/iam/v1/accounts?" in url:
            return 200, {"accounts": [{"id": "acc" + w["id"][3:], "ownerUserId": row(w)}
                                      for w in self.people.values()]}
        if "/iam/v1/projects?" in url:
            return 200, {"projects": [{"id": "prj1"}]}
        if url.endswith("/iam/v1/accounts/" + SEEDED_SYSTEM_ACCOUNT):
            # Чужой посеянный аккаунт читает только администратор облака.
            sub = token_claims(kw.get("token", "")).get("sub")
            if sub in self.admins or self.inj.get("plain_is_admin"):
                return 200, {"id": SEEDED_SYSTEM_ACCOUNT}
            return 404, {"code": 5, "message": f"Account {SEEDED_SYSTEM_ACCOUNT} not found"}
        if "/iam/v1/accounts/" in url:
            account = url.rsplit("/", 1)[1]
            owner = "usr" + account[3:]
            return 200, {"id": account, "ownerUserId": "" if self.inj.get("esc_owner_removed") else owner}
        return 404, {}


class _Mail:
    def __init__(self, world):
        self.world = world

    def letters(self, to):
        return self.world.mailbox_letters(to)


def _census_surface() -> str | None:
    path = ROOT / ".github" / "scripts" / "newman-suite-debt.py"
    spec = importlib.util.spec_from_file_location("newman_suite_debt_ceremony_seed", path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod.surface_of("", {"iamRegistryTokenBaseUrl", "ownRestBaseUrl"}), mod


def self_test_failclosed() -> None:
    from contextlib import redirect_stderr, redirect_stdout
    from io import StringIO
    from unittest.mock import patch

    print("=== посев перед свёрткой базы (--failclosed) ===")
    module = sys.modules[__name__]

    def invoke(account_status=200, **inject):
        world = _WaveWorld(letter_lag=0, **inject)
        ask = world.json_ask

        def read(url, **kw):
            if account_status != 200 and "/iam/v1/accounts/" in url:
                return account_status, {}
            return ask(url, **kw)

        errors = StringIO()
        with (patch.object(module, "Surfaces", return_value=world) as surfaces,
              patch.object(module, "LaneHttp", return_value=world),
              patch.object(own_seed, "Http", return_value=world),
              patch.object(own_seed, "Mailbox", return_value=_Mail(world)),
              patch.object(world, "json_ask", side_effect=read) as requests,
              patch.object(module, "write_env", return_value=2) as write,
              redirect_stderr(errors)):
            rc = main(["--failclosed", "--lane-url", world.own, "--issuance-url", world.issuance,
                       "--own-url", world.own, "--grpc-addr", "127.0.0.1:1",
                       "--pki", "/nonexistent-pki", "--mailbox-url", world.own,
                       "--env-file", "/nonexistent/env.json", "--email-domain", "stand.invalid"])
        return rc, world, surfaces.call_args, requests.call_args_list, write.call_args, errors.getvalue()

    rc, world, tls, requests, saved, _ = invoke()
    values = saved.args[0] if saved else {}
    token = values.get("jwtHumanCeremony")
    account_id = values.get("ceremonyAccountId")
    person = next(iter(world.people.values()), {})
    claims = token_claims(token) if token else {}
    _c("один подтверждённый человек уровня «1», один клиент; в окружение уходят два ключа",
       rc == 0 and len(world.people) == len(world.base.clients) == 1
       and not world.admins and person.get("verified") is True
       and claims.get("kaname_principal_type") == "user" and claims.get("acr") == "1"
       and claims.get("sub") == person.get("id") and set(values) == set(FAILCLOSED_KEYS))
    _c("автономный стенд предъявляет лист службы, аккаунт прочитан своим предъявителем",
       tls.kwargs["present_service_leaf"] is True and any(
           request.args == (f"{world.own}/iam/v1/accounts/{account_id}",)
           and request.kwargs.get("token") == token for request in requests))

    for opts, reason in (({"account_status": 503}, "ответило 503, ждали 200"),
                         ({"esc_owner_removed": True}, "не подтвердил id личного аккаунта и его владельца")):
        rc, _, _, _, saved, errors = invoke(**opts)
        _c("окружение не записано, если " + reason,
           rc == RC_FINDING and saved is None and reason in errors)

    for options in ([], ["--wave"], ["--failclosed"]):
        output = StringIO()
        with redirect_stdout(output):
            rc = main(options + ["--minted-keys"])
        _c("перечень --minted-keys сохраняет обе прежние группы ключей " + str(options),
           rc == 0 and tuple(output.getvalue().splitlines()) == WAVE_KEYS + MINTED_SUPERVISOR
           and set(FAILCLOSED_KEYS) <= set(WAVE_KEYS))


def self_test() -> int:
    import tempfile
    from unittest.mock import patch

    surface = object.__new__(Surfaces)
    surface.verify_grpc = True
    surface.pki = pathlib.Path("/pki")
    surface.proto = pathlib.Path("/proto")
    surface.grpc = "localhost:1234"
    for client_leaf in ("srv", "edge"):
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, "{}", "")) as call:
            assert surface._grpcurl(client_leaf, "stub.proto", "iam.Stub", {"fixture": True}) == (0, "{}")
        command = call.call_args.args[0]
        assert command[command.index("-cacert") + 1] == "/pki/ca.crt"
        assert command[command.index("-cert") + 1] == f"/pki/{client_leaf}.crt"
        assert command[command.index("-key") + 1] == f"/pki/{client_leaf}.key"
        assert command[-4:] == ["-d", "@", "localhost:1234", "iam.Stub"]
        assert "-insecure" not in command and "fixture" not in repr(command)
        assert json.loads(call.call_args.kwargs["input"]) == {"fixture": True}
    error = subprocess.CompletedProcess([], 1, "private data", "ERROR:\n  Code: PermissionDenied\n  Message: private data")
    with patch("subprocess.run", return_value=error):
        assert surface._grpcurl("edge", "stub.proto", "iam.Stub", {}) == (1, "PermissionDenied")

    print("=== посев церемонии: различение исходов ===")
    E, P = "h@stand.invalid", "correct-horse"

    # Отказы семи шагов наступают ДО надзора облака: подставной стенд базового
    # режима его не умеет и не обязан. Законный мир чарта — целиком, с надзором, —
    # мир волны с человеком стенда (`chart` ниже).
    def go(stand=None, lane=None):
        return _outcome(lambda: seed(stand or _FakeStand(), lane or _FakeLane(), E, P, "t",
                                     http=None, mailbox=None, domain="stand.invalid"))

    def chart(**inj):
        w = _WaveWorld(**inj)
        w.people[E] = {"id": "usrstand", "pw": P, "verified": True}
        return _outcome(lambda: seed(w, w, E, P, "t", http=w, mailbox=_Mail(w),
                                     domain="stand.invalid", sleep=w.sleep)), w

    got, _ = chart()
    vals = json.loads(got[1]) if got[0] == "ok" else {}
    _c("(−) законный мир — предъявитель человека выкован, клиенты разные",
       got[0] == "ok" and token_claims(vals.get("jwtHumanCeremony", "e30.e30.x")).get("sub") == "usrstand"
       and vals.get("oauthClientId") != vals.get("oauthOtherClientId"), f"{got}")
    for label, inj, needle in (
        ("фронт не принял бутстрап", {"boot_refused": True}, "НЕ ПРИНЯЛ бутстрап"),
        ("Create отказал операцией", {"op_error": True}, "не завершилась успехом"),
        ("Create не завершился синхронно", {"not_done": True}, "не завершилась успехом"),
        ("клиент заведён публичным (способ none)", {"method": "none"}, "конфиденциальным"),
        ("способ секретом, секрета в ответе нет", {"no_secret": True}, "Р4"),
        ("авторизация без перенаправления", {"no_redirect": True}, "ждали 302"),
        ("state не возвращён дословно", {"state_changed": True}, "state"),
        ("обмен отвергнут", {"exchange_refused": True}, "обмен кода"),
        ("фронт не принял токен церемонии", {"me_refused": True}, "НЕ ПРИНЯЛ токен"),
        ("субъект токена — другой человек", {"other_subject": True}, "субъект"),
    ):
        got = go(stand=_FakeStand(**inj))
        _c(f"(+) {label} — находка, причина названа", got[0] == "finding" and needle in got[1],
           f"{got}")
    got = go(lane=_FakeLane(login_code=401))
    _c("(+) вход человека отвергнут — находка", got[0] == "finding" and "401" in got[1], f"{got}")
    got = go(stand=_FakeStand(mint_down=True))
    _c("(+) :9091 молчит — условие не создано, а не находка", got[0] == "unmet", f"{got}")

    saved = {k: os.environ.pop(k, None) for k in (ENV_EMAIL, ENV_PASSWORD)}
    got = _outcome(credentials)
    _c("(+) стенд не передал человека — условие не создано", got[0] == "unmet", f"{got}")
    for k, v in saved.items():
        if v is not None:
            os.environ[k] = v

    with tempfile.TemporaryDirectory() as tmp:
        got = _outcome(lambda: Surfaces(pathlib.Path(tmp), "127.0.0.1:1", "https://x",
                                        "https://y", ROOT / "proto"))
        _c("(+) листов нет — условие не создано", got[0] == "unmet", f"{got}")

        ok, _ = chart()
        patch = env_patch(json.loads(ok[1])) if ok[0] == "ok" else {}
        _c("режим стенда чарта: объявленные ключи = записываемые (в обе стороны)",
           set(patch) == set(BASE_KEYS), f"{sorted(patch)} против {sorted(BASE_KEYS)}")
        env, tmpl = pathlib.Path(tmp) / "env.json", pathlib.Path(tmp) / "tmpl.json"
        tmpl.write_text(json.dumps({"values": [
            {"key": "oauthClientSecret", "value": "", "type": "secret"},
            {"key": "jwtHumanCeremony", "value": "", "type": "secret"}]}), encoding="utf-8")
        write_env(patch, env, tmpl)
        doc = {v["key"]: v for v in json.loads(env.read_text(encoding="utf-8"))["values"]}
        _c("запись доезжает всеми ключами, тип secret у секретов сохранён",
           all(doc.get(k, {}).get("value") for k in BASE_KEYS)
           and doc["oauthClientSecret"].get("type") == "secret"
           and doc["jwtHumanCeremony"].get("type") == "secret", f"{sorted(doc)}")

    print("=== волна церемонии (--wave): различение исходов ===")
    _c("код по времени — вектор RFC 6238 (шаг 1, SHA-1): 287082",
       totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1) == "287082",
       totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1))

    def wave(**inj):
        w = _WaveWorld(**inj)
        return _outcome(lambda: seed_wave(w, w, w, _Mail(w), "t", "stand.invalid",
                                          sleep=w.sleep)), w

    for injection, reason in (
            ("esc_refused", "Esc revoke target is not a visible ACTIVE binding"),
            ("esc_revoke_stale", "Esc soft revoke did not retain the same REVOKED audit row"),
            ("esc_revoke_removes_row", "Esc soft revoke did not retain the same REVOKED audit row"),
            ("esc_audit_unreadable", "Esc soft revoke did not retain the same REVOKED audit row"),
            ("esc_owner_still_reads", "Esc former owner still reads the revoked owner binding"),
            ("esc_delete_stale", "Esc binding still readable after completed hard deletion"),
            ("esc_revoke_right_stale", "Esc soft revoke binding-derived right or lawful twin disagrees"),
            ("esc_lawful_twin_denied", "Esc soft revoke binding-derived right or lawful twin disagrees"),
            ("esc_owner_lost", "Esc persisted Account.ownerUserId was not preserved")):
        esc_result, _ = wave(**{injection: True})
        _c("Esc owner API setup failure is a finding: " + injection,
           esc_result[0] == "finding" and reason in esc_result[1], str(esc_result))

    # Предпосылка подставного мира: Р9 в нём ЕСТЬ и различает обе стороны
    # интервала. Без неё проверки ниже зеленели бы и на мире, где второго письма
    # не отвергает никто, — то есть на том, где дефект ненаблюдаем.
    pw = _WaveWorld()
    pw.ask("POST", "/iam/v1/auth/register", body={"email": "p@stand.invalid", "password": "x"})
    early = pw.ask("POST", "/iam/v1/auth/verify-email", body={},
                   cookies={"kaname_session": "s1-usr0001"})
    pw.sleep(_WaveWorld.RESEND_S)
    late = pw.ask("POST", "/iam/v1/auth/verify-email", body={},
                  cookies={"kaname_session": "s1-usr0001"})
    _c("предпосылка мира: письмо раньше интервала Р9 — 429, после интервала — 200",
       early[0] == 429 and "too many attempts" in early[2] and late[0] == 200,
       f"раньше {early[0]}, после {late[0]}")
    lw = _WaveWorld()
    lw.ask("POST", "/iam/v1/auth/register", body={"email": "p@stand.invalid", "password": "x"})
    in_flight = lw.mailbox_letters("p@stand.invalid")
    lw.sleep(own_seed.LETTER_POLL_S)
    arrived = lw.mailbox_letters("p@stand.invalid")
    _c("предпосылка мира: письмо регистрации к первому чтению в пути, через шаг опроса — в приёмнике",
       in_flight == [] and len(arrived) == 1,
       f"к первому чтению {len(in_flight)}, через шаг {len(arrived)}")

    got, world = wave()
    vals = json.loads(got[1]) if got[0] == "ok" else {}
    levels = {k: token_claims(v).get("acr") for k, v in vals.items() if k.startswith("jwt")}
    _c("(−) законный мир волны — записываемые ключи = объявленные (в обе стороны)",
       got[0] == "ok" and set(env_patch(vals, WAVE_KEYS)) == set(WAVE_KEYS)
       and set(vals) == set(WAVE_KEYS), f"{got[0]}: {sorted(set(vals) ^ set(WAVE_KEYS))}")
    _c("(−) уровень каждого предъявителя — по имени слота: `…StepUp` — «2», прочие — «1»",
       bool(levels) and all(lv == ("2" if k.endswith("StepUp") else "1")
                            for k, lv in levels.items()), f"{levels}")
    _c("(−) администраторами облака стали ровно люди слотов администраторов",
       got[0] == "ok" and world.admins == {vals.get(slot_keys(s)[2]) for s in ADMIN_SLOTS}
       and len(world.admins) == len(ADMIN_SLOTS), f"{sorted(world.admins)}")
    _c("(−) люди волны разные, и каждый подтвердил адрес",
       len({w["id"] for w in world.people.values()}) == len(world.people) >= 11
       and all(w["verified"] for w in world.people.values()), f"{world.people}")
    _c("(−) письмо регистрации дождано, второго не запрошено ни разу",
       got[0] == "ok" and world.requests == 0, f"запросов письма {world.requests}: {got}")
    # Ось запаздывания письма: обе законные стороны — письмо уже лежит к первому
    # чтению и письмо идёт дольше десятка шагов опроса (в пределах бюджета).
    for label, lag in (("письмо регистрации уже в приёмнике к первому чтению", 0),
                       ("письмо регистрации идёт 30 с", 30)):
        got, world = wave(letter_lag=lag)
        _c(f"(−) {label} — посев молчит, второго письма не просит",
           got[0] == "ok" and world.requests == 0, f"запросов письма {world.requests}: {got}")
    for label, inj, needle in (
        ("подтверждение второго фактора не подняло уровень", {"confirm_level_1": True},
         "уровня «2» подтверждение не дало"),
        ("сессия «2», а токен выдан уровнем «1»", {"acr_stuck": True},
         "уровень токена обязан быть уровнем сессии"),
        ("два человека получили один идентификатор", {"same_id": True},
         "перестали быть разными людьми"),
        ("заведение фактора без секрета", {"no_secret": True}, "без секрета"),
        # Причина — «не дошло», а не отказ Р9: запрос второго письма раньше срока
        # тоже упоминает письмо подтверждения, и по одному слову их не различить.
        ("письмо подтверждения не дошло", {"no_letter": True}, "не дошло до приёмника"),
        ("личный аккаунт у другого человека", {"foreign_owner": True}, "у другого человека"),
        ("GrantAdmin отказал", {"grant_refused": True}, "GrantAdmin"),
        ("выдача system_admin принята, но модели не видна", {"grant_invisible": True},
         "не видна модели"),
        ("человек без выдач читает чужое как администратор облака", {"plain_is_admin": True},
         "отрицанию набора нечем служить"),
        ("имя цели набора администраторов потеряно активацией", {"target_name_lost": True},
         "утверждение о нём не различает правку"),
    ):
        got, _ = wave(**inj)
        _c(f"(+) {label} — находка, причина названа",
           got[0] == "finding" and needle in got[1], f"{got}")

    print("=== надзор облака на стенде чарта (kaname#468): различение исходов ===")
    got, world = chart()
    vals = json.loads(got[1]) if got[0] == "ok" else {}
    sup = vals.get("cloudSupervisorEmail", "")
    sup_id = (world.people.get(sup) or {}).get("id")
    _c("(−) законный мир чарта — записываемые ключи = объявленные (в обе стороны)",
       got[0] == "ok" and set(env_patch(vals)) == set(BASE_KEYS) and set(vals) == set(BASE_KEYS),
       f"{got[0]}: {sorted(set(vals) ^ set(BASE_KEYS))}")
    _c("(−) надзор облака — свой человек: не человек стенда, адрес подтверждён, пароль входит",
       bool(sup_id) and sup != E and world.people[sup]["verified"]
       and world.people[sup]["pw"] == vals.get("cloudSupervisorPassword"), f"{sup!r}: {world.people}")
    _c("(−) system_admin выдан ровно надзору облака, человеку стенда — нет",
       world.admins == {sup_id}, f"{sorted(world.admins)}")
    _c("(−) секрет фактора надзора — тот, которым подтверждено заведение (код по нему проходит)",
       vals.get("cloudSupervisorTotpSecret") == _WaveWorld.SECRET, f"{vals.get('cloudSupervisorTotpSecret')!r}")
    for label, inj, needle in (
        ("GrantAdmin надзору отказал", {"grant_refused": True}, "GrantAdmin"),
        ("выдача надзору принята, но модели не видна", {"grant_invisible": True}, "не видна модели"),
        ("заведение фактора надзора без секрета", {"no_secret": True}, "без секрета"),
        ("подтверждение фактора надзора не подняло уровень", {"confirm_level_1": True},
         "уровня «2» подтверждение не дало"),
        ("письмо подтверждения надзора не дошло", {"no_letter": True}, "не дошло до приёмника"),
    ):
        got, _ = chart(**inj)
        _c(f"(+) {label} — находка, причина названа",
           got[0] == "finding" and needle in got[1], f"{got}")
    ns = argparse.Namespace(lane_url="https://x", issuance_url="https://x", own_url="https://x",
                            grpc_addr="127.0.0.1:1", pki="/nonexistent-pki", wave=False, failclosed=False,
                            mailbox_url="", email_domain="stand.invalid",
                            env_file="/nonexistent/env.json", env_template="/nonexistent/t.json")
    got = _outcome(lambda: run(ns))
    _c("(+) стенд чарта не назвал приёмник писем — условие не создано, и названо, чего нет",
       got[0] == "unmet" and "--mailbox-url" in got[1], f"{got}")

    self_test_failclosed()

    try:
        surface, census = _census_surface()
    except Exception as e:  # noqa: BLE001 — любой отказ чтения переписи назван
        surface, census = f"<перепись не прочитана: {e}>", None
    _c("поверхность посева = поверхность, которую перепись выводит из адресов посева",
       surface == MINTED_SURFACE, f"перепись {surface!r}, посев {MINTED_SURFACE!r}")
    if census is not None:
        _c("ключи церемонии распознаны переписью как ключи ЦЕРЕМОНИИ, прочие — нет",
           all(census.is_ceremony_key(k) for k in MINTED_CEREMONY + MINTED_WAVE)
           and not any(census.is_ceremony_key(k)
                       for k in MINTED_ADDRESSES + MINTED_CLIENTS + MINTED_SUPERVISOR),
           f"{[(k, census.is_ceremony_key(k)) for k in MINTED_KEYS]}")

    print()
    if _SELF:
        print(f"САМОПРОВЕРКА ПРОВАЛЕНА: {len(_SELF)} — {', '.join(_SELF)}", file=sys.stderr)
        return 1
    print("ДОКАЗАНО: предъявитель человека утверждается исходом каждого из семи шагов, "
          "«поверхность молчит» и «листов нет» отличимы от находки кодом; волна различает "
          "уровень сессии и уровень токена, разных людей и подтверждённый адрес, а письмо "
          "регистрации дожидается, не прося второго раньше интервала Р9; объявленные "
          "ключи сходятся с записью, а поверхность и природа ключей — с "
          "переписью долга.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    env = os.environ.get
    ap.add_argument("--lane-url", default=env("KANAME_CEREMONY_LANE_URL", ""),
                    help="адрес полосы входа (лист края)")
    ap.add_argument("--issuance-url", default=env("KANAME_CEREMONY_ISSUANCE_URL", ""),
                    help="адрес поверхности выдачи (:9096): авторизация и токен-эндпоинт")
    ap.add_argument("--own-url", default=env("KANAME_CEREMONY_OWN_URL", ""),
                    help="адрес собственного публичного фронта (:9098)")
    ap.add_argument("--verify-grpc", action="store_true", help="проверять CA и имя сервера внутреннего gRPC")
    ap.add_argument("--grpc-addr", default=env("KANAME_CEREMONY_GRPC_ADDR", ""),
                    help="host:port внутреннего gRPC (:9091)")
    ap.add_argument("--pki", default=env("KANAME_CEREMONY_PKI", ""),
                    help="каталог с ca.crt, srv.crt/.key (лист службы) и edge.crt/.key (лист края)")
    ap.add_argument("--env-file",
                    default=str(ROOT / "tests" / "newman" / "environments"
                                / "local.postman_environment.json"))
    ap.add_argument("--env-template",
                    default=str(ROOT / "tests" / "newman" / "environments"
                                / "local.postman_environment.template.json"))
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--wave", action="store_true",
                      help="волна церемонии автономного стенда: посев сам заводит людей "
                           "(регистрация, подтверждение адреса, второй фактор) и пишет все "
                           "ключи волны; без режима — человек стенда чарта из окружения")
    mode.add_argument("--failclosed", action="store_true",
                      help="один человек уровня 1 для волны свёртки базы автономного стенда")
    ap.add_argument("--mailbox-url", default=env("KANAME_CEREMONY_MAILBOX_URL", ""),
                    help="адрес чтения приёмника писем стенда (люди, которых посев заводит сам)")
    ap.add_argument("--email-domain", default="kaname.local",
                    help="домен адресов заводимых людей")
    ap.add_argument("--minted-keys", action="store_true",
                    help="напечатать ключи окружения, которые пишет посев, и выйти")
    ap.add_argument("--minted-surface", action="store_true",
                    help="напечатать поверхность, для которой посев куёт, и выйти")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.minted_keys:
        for k in MINTED_KEYS:
            print(k)
        return 0
    if args.minted_surface:
        print(MINTED_SURFACE)
        return 0
    if args.self_test:
        return self_test()
    try:
        return run(args)
    except Unmet as e:
        print(f"УСЛОВИЕ НЕ СОЗДАНО: {e}", file=sys.stderr)
        print("Посев не состоялся по причине, не относящейся к дереву: вердикта о продукте "
              "нет НИ ОДНОГО.", file=sys.stderr)
        return RC_UNMET
    except FINDINGS as e:
        print(f"НАХОДКА: {e}", file=sys.stderr)
        return RC_FINDING


if __name__ == "__main__":
    sys.exit(main())
