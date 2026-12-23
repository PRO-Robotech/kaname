# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Unit tests for the two HARNESS invariants that decide whether an
Operation-shaped case checks anything at all.

Both classes below produced GREEN cases that verified nothing, and neither was
visible to the assertion count or to exec-coverage.py (the request ran, the
assertions ran, they passed — against the wrong subject / the wrong object):

1. WHO POLLS THE OPERATION.  `OperationService.Get` is principal-scoped and
   hides a foreign operation as 404.  A poll step that hard-codes a default
   principal instead of the one that MINTED the operation therefore 404s on
   every case whose mutation runs as anybody else (IAM-USR-DL-CRUD-OK: 52
   failing assertions, all one root).  The poll must inherit the auth of the
   step that captured the operation id.

2. WHICH OPERATION IS POLLED.  `opId` is a single shared environment variable.
   A mutation that is REJECTED (4xx) writes no id — so the variable keeps the
   PREVIOUS case's operation, the poll fetches a stale, unrelated, already-done
   operation and `done === true` passes.  The negative silently degrades into a
   no-op (IAM-USR-INV-IDEM-REINVITE, IAM-ROL-DL-NEG-SYSTEM).  The capture must
   clear the variable BEFORE it tries to write it, so a rejected mutation leaves
   it empty and the poll fails loudly instead of passing on a foreign object.

КТО ЭТУ ПРОБУ ИСПОЛНЯЕТ: `.github/scripts/run-python-probes.py`. Состав он
собирает ОБХОДОМ дерева по образцу `tests/newman/scripts/*_test.py` (в дереве
платформы к нему добавлен `services/*/tests/newman/scripts/*_test.py`) и
НИ ОДИН файл проб по имени не называет — поэтому отдельного шага в конвейере файл
не требует, а искать вызывающего предикатом `git grep <имя файла>` бесполезно:
вызова по имени нет ни у кого. Код возврата при этом доезжает до вердикта шага.
Проводку держит `.github/scripts/run-python-probes.py`; одноимённый гейт
проводки `PRO-Robotech/kacho:tools/pythonprobes` — координата ДЕРЕВА
ПЛАТФОРМЫ, в этом репозитории его нет.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import gen  # noqa: E402


def _items(case):
    """Generated collection items of a case, keyed by bare step name."""
    col = gen._RUN.case_item(case)
    return {it["name"].split(" :: ", 1)[1]: it for it in col["item"]}


def _script(item, listen):
    for ev in item.get("event", []) or []:
        if ev.get("listen") == listen:
            return "\n".join(ev["script"]["exec"])
    return ""


# ---------------------------------------------------------------------------
# 1. Operation-poll principal inheritance
# ---------------------------------------------------------------------------

def test_poll_op_inherits_auth_of_the_step_that_minted_the_operation():
    case = gen.Case(
        id="T-INHERIT", title="t", classes=["CRUD"], priority="P0",
        steps=[
            gen.Step(name="delete-user", method="DELETE", path="/iam/v1/users/{{u}}",
                     auth="jwtInvitee",
                     test_script=[*gen.save_from_response("j.id", "opId")]),
            gen.poll_operation_until_done(),
        ],
    )
    poll = _items(case)["poll-op"]
    pre = _script(poll, "prerequest")
    assert "pm.environment.get('jwtInvitee')" in pre, (
        "poll-op must poll as the principal that minted the operation "
        "(OperationService.Get hides a foreign operation as 404)"
    )
    assert "jwtAccountAdminA" not in pre


def test_assert_op_success_and_error_inherit_the_minting_principal():
    case = gen.Case(
        id="T-INHERIT2", title="t", classes=["CRUD"], priority="P0",
        steps=[
            gen.Step(name="create", method="POST", path="/iam/v1/x", auth="jwtAccountAdminB",
                     test_script=[*gen.save_from_response("j.id", "opId")]),
            gen.poll_operation_until_done(),
            gen.assert_op_success(),
        ],
    )
    items = _items(case)
    for nm in ("poll-op", "assert-op-success"):
        assert "pm.environment.get('jwtAccountAdminB')" in _script(items[nm], "prerequest"), nm


def test_explicit_auth_on_the_poll_is_never_overridden_by_inheritance():
    case = gen.Case(
        id="T-EXPLICIT", title="t", classes=["CRUD"], priority="P0",
        steps=[
            gen.Step(name="create", method="POST", path="/iam/v1/x", auth="jwtInvitee",
                     test_script=[*gen.save_from_response("j.id", "opId")]),
            gen.poll_operation_until_done("jwtBootstrap"),
        ],
    )
    pre = _script(_items(case)["poll-op"], "prerequest")
    assert "pm.environment.get('jwtBootstrap')" in pre
    assert "jwtInvitee" not in pre


def test_inheritance_falls_back_to_the_default_when_nothing_minted_the_op():
    """A case that polls an id seeded by an EARLIER case has no local producer —
    the historical default must still apply rather than producing an unauthenticated
    (or template-literal) step."""
    case = gen.Case(
        id="T-NOPROD", title="t", classes=["CRUD"], priority="P0",
        steps=[gen.poll_operation_until_done()],
    )
    pre = _script(_items(case)["poll-op"], "prerequest")
    assert "pm.environment.get('jwtAccountAdminA')" in pre


def test_inheritance_never_makes_the_poll_anonymous():
    """An anonymous mutation is a 401 negative: it mints nothing. Inheriting
    `anonymous` would strip the Authorization header and turn the poll into a
    second 401 probe that passes for the wrong reason."""
    case = gen.Case(
        id="T-ANON", title="t", classes=["NEG"], priority="P1",
        steps=[
            gen.Step(name="create-anon", method="POST", path="/iam/v1/x", auth="anonymous",
                     test_script=[*gen.save_from_response("j.id", "opId")]),
            gen.poll_operation_until_done(),
        ],
    )
    pre = _script(_items(case)["poll-op"], "prerequest")
    assert "pm.environment.get('jwtAccountAdminA')" in pre
    assert "per-step auth: anonymous step" not in pre


def test_poll_of_a_named_op_var_inherits_from_that_vars_producer():
    """`assert_op_error(op_var=...)` reads a per-case variable; inheritance must
    follow the step that captured THAT variable, not the shared `opId`."""
    case = gen.Case(
        id="T-OPVAR", title="t", classes=["NEG"], priority="P1",
        steps=[
            gen.Step(name="unrelated", method="POST", path="/iam/v1/y", auth="jwtAccountAdminA",
                     test_script=[*gen.save_from_response("j.id", "opId")]),
            gen.Step(name="add", method="POST", path="/iam/v1/x", auth="jwtInvitee",
                     test_script=[*gen.save_from_response("j.id", "myOpId")]),
            gen.assert_op_error(9, "FAILED_PRECONDITION", op_var="myOpId"),
        ],
    )
    pre = _script(_items(case)["assert-op-error"], "prerequest")
    assert "pm.environment.get('jwtInvitee')" in pre


# ---------------------------------------------------------------------------
# 2. Operation-id reset before capture
# ---------------------------------------------------------------------------

def test_op_id_is_cleared_before_the_capture_attempt():
    js = "\n".join(gen.save_from_response("j.id", "opId"))
    assert "pm.environment.unset('opId')" in js, (
        "a rejected mutation writes no id — without a reset the variable keeps the "
        "PREVIOUS case's operation and the poll passes on a foreign object"
    )
    # The clear must precede the write, otherwise it erases the value it just saved.
    assert js.index("unset('opId')") < js.index("set('opId'")


def test_every_operation_id_variable_is_cleared_not_only_the_shared_one():
    for var in ("badRoleInvOpId", "vbcDelOpId", "rmOpId", "addAisOpId"):
        js = "\n".join(gen.save_from_response("j.id", var))
        assert f"pm.environment.unset('{var}')" in js, var


def test_non_operation_variables_are_left_alone():
    """Resource-id captures are deliberately NOT reset here: several cases save a
    resource id in one step and read it many steps later, across requests that do
    not re-return it. Widening the reset would break those; the stale-poll class is
    specific to operation ids, which are consumed immediately by the next step."""
    js = "\n".join(gen.save_from_response("j.id", "crudRoleId"))
    assert "unset(" not in js


def test_rejected_mutation_leaves_the_op_id_empty_end_to_end():
    """End-to-end shape check on generated JS: the capture block, evaluated against
    a 4xx body that carries no `id`, must leave `opId` unset."""
    case = gen.Case(
        id="T-RESET", title="t", classes=["NEG"], priority="P1",
        steps=[gen.Step(name="reject", method="POST", path="/iam/v1/x", auth="jwtAccountAdminA",
                        test_script=[*gen.save_from_response("j.id", "opId")])],
    )
    js = _script(_items(case)["reject"], "test")
    # unset unconditionally, then set only when the response actually carries one
    assert "unset('opId')" in js
    assert "if (v !== undefined && v !== null)" in js


# ---------------------------------------------------------------------------
# 3. What the poll does when there is no operation id at all
# ---------------------------------------------------------------------------
#
# Clearing the id (2) turns "poll the previous case's operation" into "poll an
# unresolved {{opId}} template". Left alone that is POLL_CAP wasted round-trips
# against the gateway ending in a confusing `invalid operation id "{{opId}}"`.
# The absence must be reported once, by name, at the guard.

def test_missing_op_id_fails_once_by_name_instead_of_polling_a_template():
    step = gen.poll_operation_until_done()
    pre = "\n".join(step.pre_script)
    assert "pm.environment.get('opId')" in pre
    assert "pm.test(" in pre, "the missing id must be REPORTED, not silently skipped"
    assert "opId" in pre
    assert "skipRequest()" in pre, "and the request must not be sent with an unresolved template"


def test_best_effort_cleanup_poll_skips_silently():
    """A `cleanup-*` delete is allowed to be refused (403/404 on a resource another
    suite already removed): there is genuinely no operation to poll, and failing
    would report a teardown detail as a defect of the case under test."""
    step = gen.poll_operation_until_done(required=False)
    pre = "\n".join(step.pre_script)
    assert "skipRequest()" in pre
    assert "pm.test(" not in pre


def test_assert_op_helpers_also_guard_the_missing_id():
    for step in (gen.assert_op_success(), gen.assert_op_error(9, "FAILED_PRECONDITION")):
        pre = "\n".join(step.pre_script)
        assert "skipRequest()" in pre, step.name
        assert "pm.test(" in pre, step.name


# ---------------------------------------------------------------------------
# 4. Tolerant negatives must still say WHICH refusal they accept
# ---------------------------------------------------------------------------

def test_unscoped_helper_tolerates_both_defensible_refusals():
    js = "\n".join(gen.assert_unscoped_rejected())
    assert "oneOf([400, 403])" in js
    assert "oneOf([3, 7])" in js


def test_unscoped_helper_pins_the_refusal_when_an_action_is_given():
    """Without this the negative passes on ANY 403 — including a permission-catalog
    miss, which denies every subject for an unrelated reason."""
    js = "\n".join(gen.assert_unscoped_rejected("iam.roles.create", "account:*"))
    assert "AUTHZ_DENIED" in js
    assert "iam.roles.create" in js
    assert "account:*" in js
    assert "empty action = permission-catalog miss" in js


# ---------------------------------------------------------------------------
# Regression guard for the collection-wide invariants these tests rely on
# ---------------------------------------------------------------------------

def test_generated_poll_step_is_valid_json_serialisable():
    case = gen.Case(
        id="T-JSON", title="t", classes=["CRUD"], priority="P0",
        steps=[
            gen.Step(name="create", method="POST", path="/iam/v1/x", auth="jwtInvitee",
                     test_script=[*gen.save_from_response("j.id", "opId")]),
            gen.poll_operation_until_done(),
        ],
    )
    json.dumps(gen._RUN.case_item(case))


# ---------------------------------------------------------------------------
# 5. Страж неразрешённой подстановки обязан смотреть и в ТЕЛО запроса
# ---------------------------------------------------------------------------
#
# Страж читал ТОЛЬКО адрес (`pm.request.url`). Идентификатор, названный в ТЕЛЕ,
# уезжал литералом `{{имя}}` — и класс, ради которого страж написан, оставался
# открытым ровно для тех шагов, которые называют предмет телом, а не путём.
#
# Замер прогона 31951162447 (шард iam, коллекция `label-revoke-nlb`): 63 запроса
# ушли с литералом `{{_t31nLsn}}` в теле, потому что создание слушателя было
# отвергнуто и переменную никто не захватил. Два из них ОТЧИТАЛИСЬ ПРОЙДЕННЫМИ:
# оба — отрицательные (`lsn-pre-grant-deny`, `lsn-post-revoke-deny`), которые
# ждут отказа в доступе. Несуществующий объект отказывает и сам, поэтому запрет
# «нечего проверять» неотличим от запрета работающего — фикстура оказалась
# СНИСХОДИТЕЛЬНЕЕ продукта.
#
# Шаги того же кейса, называющие слушателя ПУТЁМ, страж поймал — отсюда и
# асимметрия: три отказа стража против двух ложных зеленей в одном кейсе.


def _prerequest(step: gen.Step) -> str:
    item = gen._RUN.step_item(step)
    for ev in item.get("event", []):
        if ev["listen"] == "prerequest":
            return "\n".join(ev["script"]["exec"])
    return ""


def test_guard_catches_an_unresolved_placeholder_named_in_the_body():
    """Тело называет предмет — страж обязан отказать до отправки."""
    step = gen.Step(
        name="check-listener",
        method="POST",
        path="/iam/v1/internal/iam:check",
        body={"object": "nlb_listener:{{_t31nLsn}}", "relation": "v_list"},
    )
    pre = _prerequest(step)
    assert "pm.request.body" in pre, (
        "страж читает только адрес: идентификатор, названный телом, уезжает литералом"
    )
    assert "skipRequest()" in pre
    assert "pm.test(" in pre, "отсутствие обязано быть НАЗВАНО, а не тихо пропущено"


def test_guard_stays_silent_when_the_body_placeholder_is_resolvable():
    """Законный близнец: та же форма, но переменная задана — страж молчит.

    Без этой пары страж ловил бы ФОРМУ (`{{`) вместо существа и краснел бы на
    каждом шаге, который сам готовит своё тело.
    """
    step = gen.Step(
        name="check-listener",
        method="POST",
        path="/iam/v1/internal/iam:check",
        body={"object": "nlb_listener:{{_t31nLsn}}", "relation": "v_list"},
        pre_script=["pm.variables.set('_t31nLsn', 'lsn-real');"],
    )
    pre = _prerequest(step)
    assert "pm.variables.has" in pre, (
        "решение обязано зависеть от того, ЗАДАНА ли переменная, а не от наличия скобок"
    )
    assert pre.index("pm.variables.set('_t31nLsn'") < pre.index("pm.request.body"), (
        "страж обязан стоять ПОСЛЕ законных производителей тела этого шага"
    )


# ---------------------------------------------------------------------------
# Переадресация модуля на собственный фронт службы (`address_own_front`)
# ---------------------------------------------------------------------------

def _own_case():
    return gen.Case(
        id="OWN-FRONT-PROBE", title="t", classes=["CONF"], priority="P2",
        steps=[
            gen.Step(name="plain", method="GET", path="/iam/v1/roles/{{rid}}",
                     test_script=["pm.test('x', () => {});"]),
            gen.Step(name="internal", method="POST", path="/iam/v1/internal/iam:check",
                     pre_script=gen.require_env_url("ownInternalRestBaseUrl",
                                                    "/iam/v1/internal/iam:check", "внутр."),
                     test_script=["pm.test('y', () => {});"]),
        ])


def test_address_own_front_readdresses_every_unaddressed_step_to_the_own_public_front():
    case = gen.address_own_front([_own_case()], "почему")[0]
    plain = "\n".join(case.steps[0].pre_script)
    assert "pm.environment.get('ownRestBaseUrl')" in plain or \
        'pm.environment.get("ownRestBaseUrl")' in plain, plain
    assert "/iam/v1/roles/{{rid}}" in plain, plain
    # ЗАКОННЫЙ БЛИЗНЕЦ: шаг, чей фронт кейс объявил сам, не перебит вторым адресом.
    internal = "\n".join(case.steps[1].pre_script)
    assert "ownRestBaseUrl" not in internal.replace("ownInternalRestBaseUrl", ""), internal
    assert internal.count("HARNESS-CONFIG GUARD") == 1, internal


def test_address_own_front_refuses_a_readdress_without_a_reason():
    try:
        gen.address_own_front([_own_case()], "")
    except ValueError as e:
        assert "причина" in str(e)
    else:
        raise AssertionError("пустая причина принята — отказ «адреса нет» не назвал бы, что потеряно")


_ESC_FIXTURE_GRANTS = {
    "IAM-ESC-E1": ["grant-escHold", "grant-escTwinHold"],
    "IAM-ESC-E2": ["grant-escHold", "grant-escTwinHold", "grant-escSaHold",
                   "grant-escSaTwinHold", "grant-restored-escSaHold"],
    "IAM-ESC-E3": ["grant-escHold", "grant-escEditHold"],
    "IAM-ESC-E4": ["grant-escHold", "grant-escEditHold"],
}


def test_system_class_binding_create_retries_only_pre_operation_serialization_abort():
    import subprocess

    module = gen.load_cases_module(gen.CASES_DIR / "iam-system-class-subjects.py", gen._INJECTED,
                                   before=gen._reset_step_name_counters)
    case = next(c for c in module.CASES if c.id == "SC06-SECOND-ACTIVE-ALREADY-EXISTS")
    first = case.steps[0]
    negative = next(step for c in module.CASES for step in c.steps if step.name == "sc19-project")
    esc = gen.load_cases_module(gen.CASES_DIR / "iam-role-rights-stay-named.py", gen._INJECTED,
                                before=gen._reset_step_name_counters)
    for esc_case in esc.CASES:
        grants = [step for step in esc_case.steps if step.method == "POST"
                  and step.path == "/iam/v1/accessBindings" and step.name.startswith("grant-")]
        assert [grant.name for grant in grants] == _ESC_FIXTURE_GRANTS[esc_case.id]
        for grant in grants:
            script = "\n".join(grant.test_script)
            assert "[409].includes(pm.response.code)" in script
            assert "j.code === 10 && j.id === undefined && j.done === undefined && j.response === undefined" in script
            assert "_p200c < 1 && !pm.environment.get(" in script
        for step in esc_case.steps:
            if step.name in ("delete-holder-cannot-grant", "rules-refusal", "grant-authority-refusal"):
                assert "_p200retryCode" not in "\n".join(step.test_script)
    twins = [step for case in esc.CASES if case.id in ("IAM-ESC-E2", "IAM-ESC-E3")
             for step in case.steps if step.name in ("grant-escSaTwinHold", "grant-escEditHold")
             or (case.id == "IAM-ESC-E2" and step.name == "grant-escHold")]
    assert [step.name for step in twins] == ["grant-escHold", "grant-escSaTwinHold", "grant-escEditHold"]
    script = {step.name: [step.pre_script, step.test_script] for step in (first, negative, *twins)}
    driver = r"""
const assert = require('node:assert/strict');
const vm = require('node:vm');
const scripts = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const aborted = {code: 10, message: 'conflicting concurrent change, retry the request'};
const rawAborts = ['full policy population changed', 'policy source footprint changed'].map(
  reason => ({code: 10, message: 'binding decision retry exhausted: aborted\nERROR: ' + reason + ' (SQLSTATE 40001)'}));
const env = new Map([['ownRestBaseUrl', 'https://own.invalid']]);
function send(code, body, requestName = 'sc06-first') {
  let time = 0;
  const result = {retry: false, asserted: []};
  const pm = {
    info: {requestName},
    environment: {get: k => env.get(k), set: (k, v) => env.set(k, v), unset: k => env.delete(k)},
    variables: {replaceIn: value => value},
    request: {},
    response: {code, text: () => body, json: () => JSON.parse(body)},
    execution: {setNextRequest(name) {assert.equal(name, requestName); result.retry = true;}},
    test(name, fn) {try {fn(); result.asserted.push(true);} catch {result.asserted.push(false);}},
    expect: actual => ({to: {
      eql: wanted => assert.equal(actual, wanted),
      include: wanted => assert(actual.includes(wanted)),
      not: {get exist() {assert.equal(actual, undefined);}},
    }}),
  };
  for (const script of scripts[requestName])
    vm.runInNewContext(`(function(){\n${script.join('\n')}\n})()`, {pm, Date: {now: () => time += 500}});
  return result;
}
const sendAbort = () => send(409, JSON.stringify(aborted));
assert.deepEqual(sendAbort(), {retry: true, asserted: []});
assert.deepEqual(send(200, '{"id":"iop123","metadata":{"accessBindingId":"acb1"}}'),
  {retry: false, asserted: [true, false]});
assert.deepEqual(send(200, '{"id":"iop123"}'), {retry: false, asserted: [true, true]});
assert.equal(env.get('sc06AcbIdOpId'), 'iop123');
assert.equal(sendAbort().retry, true);
assert.equal(sendAbort().retry, true);
assert.deepEqual(sendAbort(), {retry: false, asserted: [false]});
assert.equal(env.has('sc06AcbIdOpId'), false);
for (const [status, body] of [
  [409, '{"code":6,"message":"already exists"}'],
  [409, '{"code":10,"message":"another abort"}'],
  [409, JSON.stringify({...aborted, id: 'iop123'})],
  [409, JSON.stringify({...aborted, done: false})],
  [409, JSON.stringify({...aborted, response: null})],
  [409, JSON.stringify({...aborted, message: 'conflicting concurrent change, the operation was not applied; submit a new request'})],
  ...rawAborts.map(body => [409, JSON.stringify(body)]),
  [409, 'non-json response'],
  [403, JSON.stringify(aborted)],
]) assert.deepEqual(send(status, body), {retry: false, asserted: [false]});
assert.deepEqual(send(409, JSON.stringify(aborted), 'sc19-project'), {retry: true, asserted: []});
const refusal = {
  code: 3,
  message: 'Illegal argument target: a grant to system class authenticated outside the cluster names its objects (allInScope is not accepted)',
  details: [{fieldViolations: [{field: 'target'}]}],
};
assert.deepEqual(send(400, JSON.stringify(refusal), 'sc19-project'),
  {retry: false, asserted: [true, true, true, true, true]});
for (const twin of ['grant-escHold', 'grant-escSaTwinHold', 'grant-escEditHold']) {
  assert.deepEqual(send(409, JSON.stringify(aborted), twin), {retry: true, asserted: []});
  assert.deepEqual(send(200, '{"id":"ioptwin"}', twin), {retry: false, asserted: [true, true]});
  assert.equal(env.get(twin.slice('grant-'.length) + 'OpId'), 'ioptwin');
  assert.deepEqual(send(409, JSON.stringify({...aborted, id: 'iopprior'}), twin), {retry: false, asserted: [false]});
  assert.deepEqual(send(409, JSON.stringify({...aborted, done: true}), twin), {retry: false, asserted: [false]});
  assert.deepEqual(send(409, JSON.stringify({...aborted, response: {}}), twin), {retry: false, asserted: [false]});
  for (const raw of rawAborts)
    assert.deepEqual(send(409, JSON.stringify(raw), twin), {retry: false, asserted: [false]});
  assert.deepEqual(send(403, '{"code":7,"message":"permission denied"}', twin), {retry: false, asserted: [false]});
}
"""
    proc = subprocess.run(["node", "-e", driver], input=json.dumps(script),
                          capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, proc.stderr


def test_self_token_issue_retries_only_the_documented_terminal_refusal():
    import subprocess

    module = gen.load_cases_module(gen.CASES_DIR / "iam-user.py", gen._INJECTED,
                                   before=gen._reset_step_name_counters)
    case = next(c for c in module.CASES if c.id == "IAM-USR-TOK-ACTAS-POS-SELF")
    items = _items(case)
    issue, poll = items["self-issues-own-token"], items["assert-op-success"]
    revoke = items["self-revokes-own-token"]
    assert "{{actAsSelfTokenId}}" in gen._url_raw(revoke)
    assert "jwtHumanCeremonyStepUp" in _script(poll, "prerequest")
    scripts = {"issue": _script(issue, "test"), "poll": _script(poll, "test"),
               "issueName": issue["name"], "pollName": poll["name"], "cap": gen.POLL_CAP}
    driver = r"""
const assert = require('node:assert/strict');
const vm = require('node:vm');
const scripts = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const env = new Map();
const serializationRefusal = {code: 10, message: 'conflicting concurrent change, the operation was not applied; submit a new request'};
const rejected = {id: 'iopfirst', done: true, error: serializationRefusal};
const success = {id: 'iopsecond', done: true, response: {'@type': 'type.googleapis.com/google.protobuf.Empty',value:{}}};
const revocationKey = 'actAsSelfTokenId';
function send(step, body, code) {
  let time = 0;
  const result = {next: null, asserted: []};
  const pm = {
    info: {requestName: scripts[step + 'Name']},
    environment: {get: k => env.get(k), set: (k, v) => env.set(k, v), unset: k => env.delete(k)},
    response: {code, text: () => JSON.stringify(body), json: () => body},
    execution: {setNextRequest(name) {result.next = name;}},
    test(name, fn) {try {fn(); result.asserted.push(true);} catch {result.asserted.push(false);}},
    expect: actual => ({to: {
      equal: wanted => assert.equal(actual, wanted),
      eql: wanted => assert.equal(actual, wanted),
      match: regex => assert.match(actual, regex),
      be: {a: type => assert.equal(typeof actual, type)},
    }}),
  };
  vm.runInNewContext(`(function(){\n${scripts[step]}\n})()`, {pm, Date: {now: () => time += 500}});
  return result;
}
function issue(id, keyId) {
  return send('issue', id === rejected.id ? rejected :
    {id, done: true, response: {token: {id: keyId}, keyId, clientId: keyId}}, 200);
}
assert.deepEqual(issue(rejected.id, 'uocfirst').asserted, [true, true, true]);
assert.deepEqual(send('poll', {...rejected, done: false}, 200), {next: scripts.pollName, asserted: []});
assert.deepEqual(send('poll', rejected, 200), {next: scripts.issueName, asserted: []});
assert.equal(env.has(revocationKey), false);
assert.equal(env.get('_opOkCount'), '1');
assert.deepEqual(issue(success.id, 'uocsecond').asserted, [true, true, true]);
assert.deepEqual(send('poll', success, 200), {next: null, asserted: [true, true, true]});
assert.equal(env.get(revocationKey), 'uocsecond');
env.clear();
issue(success.id, 'uocsecond');
const disagreement = send('poll', {...rejected, id: success.id}, 200);
assert.equal(disagreement.next, null);
assert(disagreement.asserted.includes(false));
assert(!env.has(revocationKey));
env.clear();
issue(success.id, 'uocsecond');
const leaked = send('poll', {...success, metadata: {keyId: 'uocsecond'}}, 200);
assert(leaked.asserted.includes(false));
assert(!env.has(revocationKey));
for (const [body, code] of [
  [{...rejected, id: 'iopwrong'}, 200],
  [{...rejected, error: {code: 7, message: 'permission denied'}}, 200],
  [{...rejected, error: {...serializationRefusal, message: 'Authority changed, retry'}}, 200],
  [{...rejected, response: {}}, 200],
  [rejected, 409],
  [rejected, undefined],
]) {
  env.clear();
  issue(rejected.id, 'uocfirst');
  const final = send('poll', body, code);
  assert.equal(final.next, null);
  assert(final.asserted.includes(false));
  assert.equal(env.has(revocationKey), false);
}
env.clear();
issue(rejected.id, 'uocfirst');
assert.deepEqual(send('issue', rejected, 409), {next: null, asserted: [true, false]});
assert.equal(env.has('actAsSelfIssueOpId'), false);
env.clear();
issue(rejected.id, 'uocfirst');
assert.equal(send('poll', rejected, 200).next, scripts.issueName);
issue(success.id, 'uocsecond');
assert.deepEqual(send('poll', {...rejected, id: success.id}, 200), {next: null, asserted: [true, false]});
env.clear();
issue(rejected.id, 'uocfirst');
assert.equal(send('poll', rejected, 200).next, scripts.issueName);
issue(rejected.id, 'uocsecond');
assert.deepEqual(send('poll', {...success, id: rejected.id}, 200), {next: null, asserted: [false]});
env.clear();
issue(rejected.id, 'uocfirst');
env.set('_opOkStarted', scripts.pollName);
env.set('_opOkCount', String(scripts.cap));
assert.deepEqual(send('poll', rejected, 200), {next: null, asserted: [true, false]});
"""
    proc = subprocess.run(["node", "-e", driver], input=json.dumps(scripts),
                          capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, proc.stderr


# ESC: пропущенная мутация не должна подтверждать чужую завершённую операцию.
def _esc_fixture():
    return gen.load_cases_module(
        gen.CASES_DIR / "iam-role-rights-stay-named.py", gen._INJECTED,
        before=gen._reset_step_name_counters)


def test_esc_fixture_setups_retry_the_terminal_rollback():
    fixture = _esc_fixture()
    expected = [("IAM-ESC-E1", "create-escRole"), ("IAM-ESC-E1", "create-escBoth"),
                ("IAM-ESC-E1", "create-escGroup"), ("IAM-ESC-E1", "create-escEmptyGroup"),
                ("IAM-ESC-E1", "create-escSa"), ("IAM-ESC-E1", "create-escGrantRole"),
                ("IAM-ESC-E1", "create-escDelete"),
                ("IAM-ESC-E1", "create-escWildcard"),
                ("IAM-ESC-E1", "create-escRegistryDelete"),
                ("IAM-ESC-E1", "create-escMutationTarget"),
                ("IAM-ESC-E1", "create-escSaDelete"), ("IAM-ESC-E1", "create-escSaBoth"),
                ("IAM-ESC-E1", "create-escMemberA"), ("IAM-ESC-E1", "create-escMemberB"),
                ("IAM-ESC-E1", "create-escGroupRole"),
                ("IAM-ESC-E2", "lawful-twin-real-update"),
                ("IAM-ESC-E3", "description-control-rya2"), ("IAM-ESC-E3", "admin-rules-twin")]
    cleanups = {
        "IAM-ESC-E1": ["delete-escHold", "delete-escGranted", "delete-escTwinHold", "delete-escWildcard",
                       "delete-escDelete", "delete-escGrantRole", "delete-escSa"],
        "IAM-ESC-E2": ["delete-escHold", "delete-escTwinHold", "delete-escBoth", "delete-escRegistryDelete",
                       "delete-escSaHold", "delete-escSaTwinHold", "delete-restored-escSaHold",
                       "delete-escSaBoth", "delete-escSaDelete"],
        "IAM-ESC-E3": ["delete-escEditHold", "delete-escHold", "delete-escRole"],
        "IAM-ESC-E4": ["delete-escEditHold", "delete-escHold", "delete-escGroup", "delete-escEmptyGroup",
                       "delete-escGroupRole", "delete-escMemberA"],
    }
    role_inputs = {
        ("IAM-ESC-E1", "create-escRole"): ("registry", "registries", ["get"]),
        ("IAM-ESC-E1", "create-escBoth"): ("registry", "registries", ["update", "delete"]),
        ("IAM-ESC-E1", "create-escGrantRole"): ("registry", "registries", ["get"]),
        ("IAM-ESC-E1", "create-escDelete"): ("iam", "project", ["delete"]),
        ("IAM-ESC-E1", "create-escWildcard"): ("iam", "project", ["*"]),
        ("IAM-ESC-E1", "create-escRegistryDelete"): ("registry", "registries", ["delete"]),
        ("IAM-ESC-E1", "create-escSaDelete"): ("iam", "serviceAccount", ["delete"]),
        ("IAM-ESC-E1", "create-escSaBoth"): ("iam", "serviceAccount", ["update", "delete"]),
        ("IAM-ESC-E1", "create-escGroupRole"): ("registry", "registries", ["get"]),
    }
    fixtures = {
        ("IAM-ESC-E1", "create-escSa"): ("escSa", "jwtAccountAdminA", "serviceAccountId"),
        ("IAM-ESC-E1", "create-escMutationTarget"): ("escMutationTarget", "jwtAccountAdminA", "serviceAccountId"),
        ("IAM-ESC-E1", "create-escGroup"): ("escGroup", "jwtAccountAdminAStepUp", "groupId"),
        ("IAM-ESC-E1", "create-escEmptyGroup"): ("escEmptyGroup", "jwtAccountAdminAStepUp", "groupId"),
        ("IAM-ESC-E1", "create-escMemberA"): ("escMemberA", "jwtAccountAdminA", "serviceAccountId"),
        ("IAM-ESC-E1", "create-escMemberB"): ("escMemberB", "jwtAccountAdminB", "serviceAccountId"),
    }
    fixtures.update({key: (key[1].removeprefix("create-"), "jwtAccountAdminAStepUp", "roleId")
                     for key in role_inputs})
    redirects = []
    for case in fixture.CASES:
        items = _items(case)
        grant_names = _ESC_FIXTURE_GRANTS[case.id]
        cleanup_names = cleanups[case.id]
        possible_targets = [name for case_id, name in expected if case_id == case.id] + grant_names + cleanup_names
        order = list(items)
        for index, item in enumerate(items.values()):
            script = _script(item, "test")
            if "the operation was not applied; submit a new request" in script:
                target = [name for name in possible_targets
                          if f"setNextRequest({gen.js_str(f'{case.id} :: {name}')})" in script]
                assert len(target) == 1
                name = target[0]
                assert index > 0 and order[index - 1] == name
                redirect = (case.id, name)
                if name in grant_names:
                    resource = name.removeprefix("grant-").removeprefix("restored-")
                    op_var = resource + "OpId"
                    retry = gen.js_str(op_var + "Unapplied")
                    submission = _script(items[name], "test")
                    assert f"_p200c < 1 && !pm.environment.get({retry})" in submission
                    assert f"const retired = pm.environment.get({retry});" in script
                    assert f"/operations/{{{{{op_var}}}}}" in item["request"]["url"]["raw"]
                elif name in cleanup_names:
                    submission = items[name]
                    op_var = name.replace("-", "_") + "OpId"
                    assert submission["request"]["method"] == "DELETE"
                    assert "conflicting concurrent change, retry the request" not in _script(submission, "test")
                    assert f"/operations/{{{{{op_var}}}}}" in item["request"]["url"]["raw"]
                    assert f"pm.environment.get({gen.js_str(op_var + 'UnappliedPending')})" in _script(submission, "prerequest")
                else:
                    redirects.append(redirect)
                if redirect in fixtures:
                    resource, auth, id_field = fixtures[redirect]
                    op_var = resource + "CreateOpId"
                    assert f"/operations/{{{{{op_var}}}}}" in item["request"]["url"]["raw"]
                    assert f"pm.environment.get({gen.js_str(auth)})" in _script(item, "prerequest")
                    create_pre = _script(items[target[0]], "prerequest")
                    assert f"pm.environment.unset({gen.js_str(resource)})" in create_pre
                    assert "type.googleapis.com/google.protobuf.Empty" in script
                    assert "j.response.id" not in script
                    listing = items[name + "-read-created"]
                    history = items[name + "-verify-creation"]
                    assert f"pm.environment.get({gen.js_str(auth)})" in _script(listing, "prerequest")
                    assert f"pm.environment.get({gen.js_str(auth)})" in _script(history, "prerequest")
                    assert "row.id === operation" in _script(history, "test")
                    assert "record.description === 'Create'" in _script(history, "test")
                    assert f"if (committed) pm.environment.set({gen.js_str(resource)}, candidate);" in _script(history, "test")
                    prefix = {"roleId": "rol", "groupId": "grp", "serviceAccountId": "sva"}[id_field]
                    assert f"/^{prefix}[a-z0-9]+$/" in _script(listing, "test")
                    if redirect in role_inputs:
                        assert f"pm.environment.get({gen.js_str(auth)})" in create_pre
                        assert "accountId={{accountAId}}" in gen._url_raw(listing)
                        request = items[target[0]]["request"]
                        assert request["method"] == "POST" and request["url"]["raw"].endswith("/iam/v1/roles")
                        module, kind, verbs = role_inputs[redirect]
                        assert json.loads(request["body"]["raw"]) == {
                            "name": resource.lower() + "_{{runId}}",
                            "definitionTier": {"tierType": "iam.account", "tierId": "{{accountAId}}"},
                            "rules": [{"module": module, "resources": [kind], "verbs": verbs}],
                        }
                if redirect == ("IAM-ESC-E2", "lawful-twin-real-update"):
                    assert "/operations/{{escLawfulTwinOpId}}" in item["request"]["url"]["raw"]
                    retired = "JSON.parse(pm.environment.get('_escLawfulTwinOpIdUnapplied') || '[]')"
                    for receipt in ("!j.metadata", "type.googleapis.com/google.protobuf.Empty", "pm.environment.get('escMutationTarget')",
                                    "pm.environment.get('accountAId')", retired,
                                    "j.id === expected && !retired.includes(j.id)", "j.response === undefined",
                                    "retired.length < 2", "[1000, 2000][retired.length]"):
                        assert receipt in script
                    submit = _script(items[name], "test")
                    assert retired in submit and "!retired.includes(j.id)" in submit
                    assert "pm.environment.unset('escLawfulTwinOpId')" in _script(items[name], "prerequest")
                    assert "pm.environment.get('jwtHumanEscStepUp')" in _script(item, "prerequest")
                if redirect == ("IAM-ESC-E3", "description-control-rya2"):
                    submission = _script(items[target[0]], "test")
                    assert "[403,404].includes(pm.response.code) && _arc < 15" in submission
                    assert "/operations/{{description_controlOpId}}" in item["request"]["url"]["raw"]
        for boundary in (grant_names, cleanup_names):
            assert [name for item in items.values() for name in boundary
                    if f"setNextRequest({gen.js_str(f'{case.id} :: {name}')})" in _script(item, "test")] == boundary
    assert redirects == expected
    case = next(case for case in fixture.CASES if case.id == "IAM-ESC-E1")
    first_writes = [item["name"] for item in _items(case).values() if item["request"]["method"] != "GET"]
    preparation = [f"{case_id} :: {step}" for case_id, step in expected if case_id == "IAM-ESC-E1"]
    assert first_writes[:len(preparation) + 1] == [*preparation, "IAM-ESC-E1 :: grant-escHold"]
    cases = {case.id: _items(case) for case in fixture.CASES}
    assert [case_id for case_id, items in cases.items() if "create-escBoth" in items] == ["IAM-ESC-E1"]
    twin = cases["IAM-ESC-E2"]
    assert json.loads(twin["grant-escTwinHold"]["request"]["body"]["raw"])["roleId"] == "{{escBoth}}"
    assert twin["delete-escBoth"]["request"]["url"]["raw"].endswith("/iam/v1/roles/{{escBoth}}")
    assert "[403,404].includes(pm.response.code) && _arc < 15" in _script(twin["delete-escBoth"], "test")
    for case_id, names in fixture.prepared_targets.items():
        for name in names:
            assert "[403,404].includes(pm.response.code) && _arc < 15" in _script(cases[case_id][name], "test")
    assert twin["grant-restored-escSaHold"]["request"] == twin["grant-escSaHold"]["request"]
    assert twin["delete-restored-escSaHold"]["request"] == twin["delete-escSaHold"]["request"]
    case = next(case for case in fixture.CASES if case.id == "IAM-ESC-E3")
    refusal = _script(_items(case)["rules-refusal"], "test")
    assert "status 403" in refusal and "refusal bytes equal same-method door refusal" in refusal


def test_esc_e3_requires_the_project_binding_to_materialize_before_the_first_refusal():
    import subprocess

    case = next(case for case in _esc_fixture().CASES if case.id == "IAM-ESC-E3")
    items = _items(case)
    before = list(items).index("door-refusal")
    assert list(items)[before - 5:before] == [
        "grant-escHold", "assert-op-success", "grant-escHold-read-created",
        "grant-escHold-verify-creation", "esc-hold-materialized"]
    for name in ("door-refusal", "rules-refusal", "admin-rules-twin"):
        assert "setNextRequest" not in _script(items[name], "test")
    read = items["esc-hold-materialized"]
    assert read["request"]["method"] == "GET"
    assert read["request"]["url"]["raw"].endswith("/iam/v1/accessBindings/{{escHold}}")
    assert "pm.environment.get('jwtAccountAdminAStepUp')" in _script(read, "prerequest")
    driver = r"""
const assert = require('node:assert/strict');
const vm = require('node:vm');
const script = require('node:fs').readFileSync(0, 'utf8');
const env = new Map(Object.entries({
  escHold: 'binding', escRole: 'role', gdRegistryProjectId: 'project', humanEscUserId: 'human'
}));
const binding = {id: 'binding', status: 'ACTIVE', roleId: 'role', scopeType: 'iam.project',
  scopeId: 'project', subjects: [{type: 'SUBJECT_TYPE_USER', id: 'human'}]};
const live = {...binding, materializedAt: '2026-12-17T10:00:00Z'};
function read(code, body) {
  let time = 0, next = null;
  const checks = [];
  const pm = {
    info: {requestName: 'read'},
    environment: {get: k => env.get(k), set: (k, v) => env.set(k, v), unset: k => env.delete(k)},
    response: {code, json: () => body, text: () => JSON.stringify(body)},
    execution: {setNextRequest(name) {next = name;}},
    test(_, fn) {try {fn(); checks.push(true);} catch {checks.push(false);}},
    expect: actual => ({to: {eql: wanted => assert.deepEqual(actual, wanted)}}),
  };
  vm.runInNewContext(`(function(){\n${script}\n})()`, {pm, Date: {now: () => time += 100, parse: Date.parse}});
  if (next !== null) {assert.equal(next, 'read'); return 'retry';}
  assert.ok(checks.length);
  return checks.every(Boolean) ? 'pass' : 'fail';
}
assert.equal(read(200, binding), 'retry');
assert.equal(read(200, {...binding, materializedAt: null}), 'retry');
assert.equal(read(200, live), 'pass');
for (const change of [{id:'other'}, {roleId:'other'}, {scopeId:'other'}, {status:'REVOKED'},
                      {subjects:[{id:'other',type:'SUBJECT_TYPE_USER'}]},
                      {scopeType:'iam.account'}, {subjects:[]}, {materializedAt:'invalid'}]) {
  assert.equal(read(200, {...live, ...change}), 'fail');
}
assert.equal(read(409, live), 'fail');
for (let i=0; i<Number(process.argv[1]); i++) assert.equal(read(200, binding), 'retry');
assert.equal(read(200, binding), 'fail');
"""
    subprocess.run(["node", "-e", driver, str(gen.POLL_CAP)], input=_script(read, "test"),
                   text=True, check=True, timeout=15)


def test_esc_e3_retries_only_confirmed_rollbacks_of_positive_role_updates():
    import subprocess

    case = next(case for case in _esc_fixture().CASES if case.id == "IAM-ESC-E3")
    items = _items(case)
    submit = items["description-control-rya2"]
    poll = items["assert-op-success #3"]
    deny = items["rules-refusal"]
    assert submit["request"]["method"] == deny["request"]["method"] == "PATCH"
    assert submit["request"]["url"] == deny["request"]["url"]
    assert json.loads(submit["request"]["body"]["raw"]) == {
        "updateMask": "description", "description": "ESC-E3 control"}
    assert json.loads(deny["request"]["body"]["raw"])["updateMask"] == "rules"
    for assertion in ("status 403", "PERMISSION_DENIED", "refusal bytes equal same-method door refusal"):
        assert assertion in _script(deny, "test")

    admin = items["admin-rules-twin"]
    assert admin["request"] == deny["request"] == items["door-refusal"]["request"]
    assert "pm.environment.get('jwtAccountAdminAStepUp')" in _script(admin, "prerequest")
    assert "pm.environment.get('jwtHumanEscStepUp')" in _script(deny, "prerequest")
    for step in (admin, deny, items["door-refusal"]):
        assert "setNextRequest" not in _script(step, "test")
    driver = r"""
const assert = require('node:assert/strict');
const vm = require('node:vm');
const scripts = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const env = new Map();
const role = 'fixture-role';
const metadata = {'@type': 'type.googleapis.com/kaname.cloud.iam.v1.UpdateRoleMetadata', roleId: role};
const refusal = {code: 10, message: 'conflicting concurrent change, the operation was not applied; submit a new request'};
const aborted = id => ({id, done: true, error: refusal});
const succeeded = id => ({id, done: true, response: {'@type':'type.googleapis.com/google.protobuf.Empty',value:{}}});

function poll(body, code = 200) {
  let time = 0;
  const result = {next: null, asserted: []};
  const pm = {
    info: {requestName: scripts.pollName},
    environment: {get: k => env.get(k), set: (k, v) => env.set(k, v), unset: k => env.delete(k)},
    response: {code, json: () => body},
    execution: {setNextRequest(name) {result.next = name;}},
    test(name, fn) {try {fn(); result.asserted.push(true);} catch {result.asserted.push(false);}},
    expect: actual => ({to: {eql: wanted => assert.equal(actual, wanted)}}),
  };
  vm.runInNewContext(`(function(){\n${scripts.poll}\n})()`, {pm, Date: {now: () => time += 100}});
  result.waitMs = time;
  return result;
}

const expectId = id => env.set(scripts.op, id);
function start() {
  env.clear();
  env.set('escRole', role);
  expectId('first');
}
function twoRollbacks() {
  start();
  assert.equal(poll({id: 'first', done: false}).next, scripts.pollName);
  for (const [id, nextId, delay] of [['first', 'second', 1000], ['second', 'third', 2000]]) {
    const retry = poll(aborted(id));
    assert.deepEqual([retry.next, retry.asserted], [scripts.submitName, []]);
    assert(retry.waitMs >= delay && retry.waitMs <= delay + 100);
    assert.equal(env.get('_opOkCount'), '1');
    expectId(nextId);
  }
}
function assertFinal(result) {
  assert.equal(result.next, null);
  assert(result.asserted.includes(false));
  assert.equal(env.has('_' + scripts.op + 'Unapplied'), false);
}

twoRollbacks();
assert.deepEqual(poll(succeeded('third')).asserted, [true, true]);
assert.equal(env.has('_' + scripts.op + 'Unapplied'), false);
twoRollbacks();
assertFinal(poll(aborted('third')));
for (const staleId of ['first', 'second']) {
  twoRollbacks();
  expectId(staleId);
  assertFinal(poll(succeeded(staleId)));
}
for (const [body, code] of [
  [aborted('wrong-operation'), 200],
  [{...aborted('first'), metadata: {...metadata, roleId: 'other-role'}}, 200],
  [{...aborted('first'), metadata: {...metadata, '@type': 'wrong-metadata'}}, 200],
  [{...aborted('first'), metadata}, 200],
  [{...aborted('first'), error: {code: 7, message: 'permission denied'}}, 200],
  [{...aborted('first'), error: {...refusal, message: 'conflicting concurrent change, retry the request'}}, 200],
  [{...aborted('first'), response: null}, 200],
  [aborted('first'), 403],
  [undefined, 200],
]) {
  start();
  assertFinal(poll(body, code));
}
for (const body of [aborted('first'), {id: 'first', done: false}]) {
  start();
  env.set('_opOkStarted', scripts.pollName);
  env.set('_opOkCount', String(scripts.cap));
  assertFinal(poll(body));
}
"""
    for target, receipt, op in ((submit, poll, "description_controlOpId"),
                                (admin, items["assert-op-success #4"], "admin_rules_twinOpId")):
        assert "{{" + op + "}}" in gen._url_raw(receipt)
        assert f"pm.environment.unset({gen.js_str(op)})" in _script(target, "prerequest")
        scripts = {"poll": _script(receipt, "test"), "pollName": receipt["name"],
                   "submitName": target["name"], "cap": gen.POLL_CAP, "op": op}
        proc = subprocess.run(["node", "-e", driver], input=json.dumps(scripts),
                              capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, proc.stderr


def test_fresh_invite_probes_use_only_the_committed_user_and_keep_denials_single():
    module = gen.load_cases_module(gen.CASES_DIR / "iam-user.py", gen._INJECTED,
                                   before=gen._reset_step_name_counters)
    covered = []
    for case in module.CASES:
        items = _items(case)
        for i, item in enumerate(items.values()):
            if not gen._url_raw(item).endswith("/iam/v1/users:invite"):
                continue
            name = item["name"].split(" :: ")[-1]
            if name not in ("invite-blockprobe", "invite-unblockprobe", "invite-crossprobe",
                            "invite-govprobe", "invite-exclprobe", "invite-holdprobe",
                            "invite-freeprobe", "invite-rmidprobe", "invite-actas-invitee",
                            "invite-read-invitee", "invite-read-tenant-target"):
                continue
            covered.append(name)
            assert "_provisionalIds" not in _script(item, "test")
            assert "setNextRequest" not in _script(item, "test")
            receipt = list(items.values())[i + 1]
            script = _script(receipt, "test")
            assert f"setNextRequest({gen.js_str(item['name'])})" in script
            for guard in ("j.id === expected && j.id !== retired", "j.response === undefined",
                          "j.error.code === 10", "type.googleapis.com/google.protobuf.Empty"):
                assert guard in script
            lookup = _script(items[name + "-read-subject"], "test")
            membership = _script(items[name + "-read-membership"], "test")
            assert "row.inviteStatus === 'PENDING'" in lookup
            assert "row.email.toLowerCase() === requested.toLowerCase()" in lookup
            for guard in ("pm.environment.get('accountAId')", "row.accountId === account",
                          "row.userId === candidate", "row.state === 'PENDING'", "rows.length === 1"):
                assert guard in membership
            if name == "invite-govprobe":
                assert "govVictimIdOpId" in gen._url_raw(receipt)
                assert "pm.environment.unset('govVictimId')" in _script(item, "prerequest")
                for check in ("record-edit-denied", "identity-block-denied"):
                    assert "setNextRequest" not in _script(items[check], "test")
                    assert "403" in _script(items[check], "test")
    assert len(set(covered)) == len(covered) == 11


def test_subject_setup_retries_only_the_matching_unapplied_operation():
    import subprocess

    driver = r"""
const assert = require('node:assert/strict');
const {submit, poll, lookup, membership, name, kind, key, value, metadata, response} =
  JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const env = new Map([['accountAId', 'acc1']]);
const refused = {code: 10, message: 'conflicting concurrent change, the operation was not applied; submit a new request'};
function run(script, body) {
  const result = {next: null, failed: false};
  const pm = {
    variables: {replaceIn: v => v},
    info: {requestName: name + '-poll'},
    environment: {get: k => env.get(k), set: (k,v) => env.set(k,v), unset: k => env.delete(k)},
    execution: {setNextRequest: n => {result.next = n;}},
    response: {code: 200, json: () => body, text: () => JSON.stringify(body)},
    test: (_, fn) => {try {fn();} catch {result.failed = true;}},
    expect: v => ({to: {eql: w => assert.equal(v,w), match: r => assert.match(v,r),
                          be: {a: t => assert.equal(typeof v,t)}}}),
  };
  new Function('pm', script)(pm);
  return result;
}
const send = id => {
  const out = run(submit, {id, done:false});
  assert.equal(out.failed, false);
  assert.equal(env.has('committedId'), false);
};
const complete = (id, fields) => run(poll, {id, done:true, ...fields});
const ok = {next:null, failed:false};
const fail = {next:null, failed:true};
const retry = {next:name, failed:false};
env.set('committedId','stale');
send('iop1');
assert.deepEqual(complete('iop1', {error:refused}), retry);
send('iop2');
assert.deepEqual(complete('iop2', {error:refused}), fail);
assert.equal(env.has('committedId'), false);
for (const bad of [
  {id:'iop0', error:refused}, {error:{...refused,code:13}},
  {error:{...refused,message:'different'}}, {response,error:refused},
  {metadata:{...metadata,accountId:'other'},error:refused},
  {metadata:{...metadata,[key]:value+'2'},error:refused},
  {metadata:{...metadata,'@type':'wrong'},error:refused},
  {response:{...response,accountId:'other'}}, {response:{...response,'@type':'wrong'}},
  {response:{...response,[kind === 'Group' ? 'id':'userId']:value+'2'}}
]) {
  send('iop3');
  assert.deepEqual(complete('iop3', bad), fail);
  assert.equal(env.has('committedId'),false);
}
send('iop4');
assert.deepEqual(complete('iop4', {error:refused}), retry);
send('iop5');
const receipt = {'@type': 'type.googleapis.com/google.protobuf.Empty',value:{}};
assert.deepEqual(complete('iop5', {response:receipt}), ok);
assert.equal(env.has('committedId'),false);
const groups = [{id:value,name:'fresh',accountId:'acc1'}];
const users = [{id:value,email:'fresh@example.org'}];
const good = kind === 'Group' ? {groups} : {users};
const field = kind === 'Group' ? 'groups' : 'users';
for(const invalid of [{}, {...good,nextPageToken:'more'}, {[field]:[...good[field],...good[field]]},
  {groups:[{...groups[0],name:'wrong'}],users:[{...users[0],email:'other@example.org'}]},
  {groups:[{...groups[0],accountId:'other'}],users:[{...users[0],id:'mbr1'}]}]){
  assert.deepEqual(run(lookup,invalid),fail);
  assert.equal(env.has('committedId'),false);
}
assert.deepEqual(run(lookup,good),ok);
if(kind === 'Membership'){
  assert.equal(env.has('committedId'),false);
  for(const wrong of [{state:'ACTIVE'}, {userId:'other'}, {accountId:'other'}, {id:''}]){
    assert.deepEqual(run(membership,{memberships:[{...response,...wrong}]}), fail);
    assert.equal(env.has('committedId'),false);
    assert.deepEqual(run(lookup,good),ok);
  }
  assert.deepEqual(run(membership,{memberships:[response]}),ok);
}
assert.equal(env.get('committedId'),value);
send('iop6');
assert.deepEqual(run(lookup,good),fail);
assert.equal(env.has('committedId'),false);
"""
    for kind, key, value in (("Group", "groupId", "grp1"), ("Membership", "userId", "usr1")):
        submit, poll, lookup, *extra = gen.create_subject_fixture(
            name="create", poll_name="poll", kind=kind, auth="jwtAccountAdminA", account_var="accountAId",
            fields={"email": "fresh@example.org"} if kind == "Membership" else {"name": "fresh"},
            op_var="setupOp", result_var="committedId", poll_cap=30,
        )
        prefix = "type.googleapis.com/kaname.cloud.iam.v1."
        scripts = {
            "submit": "\n".join(submit.pre_script + submit.test_script), "poll": "\n".join(poll.test_script),
            "lookup": "\n".join(lookup.test_script), "membership": "\n".join(extra[0].test_script) if extra else "",
            "name": submit.name, "kind": kind, "key": key, "value": value,
            "metadata": {"@type": prefix + "Create" + kind + "Metadata", "accountId": "acc1", key: value},
            "response": {"@type": prefix + kind, "accountId": "acc1", "id": value if kind == "Group" else "mbr-1",
                         "userId": value, "state": "PENDING"},
        }
        subprocess.run(["node", "-e", driver], input=json.dumps(scripts), text=True, timeout=15, check=True)


def test_standalone_witnessed_rollbacks_resubmit_only_the_failed_request():
    observed = [
        ("iam-user", "IAM-USR-GOV-NEG-ACCOUNT-ADMIN", "invite-govprobe", "govVictimIdOpId"),
        ("iam-system-class-subjects", "SC08-CLASS-NOT-GROUP-MEMBER", "sc08-group", "sc08GrpOpId"),
        ("iam-rbac-subjects", "RBACSUBJ-CR-MULTI-OK", "create-e30-group", "e30GrpOpId"),
        ("rbac-visibility-set", "IAM-SET-GRP-LABEL-EXACT-OK", "create-stgrm2", "setGrpPM2Op"),
        ("iam-rbac-subjects", "RBACSUBJ-CR-MULTI-OK", "mint-e30UserId", "e30UserIdMintOp"),
        ("iam-rbac-subjects", "RBACSUBJ-PROJ-NEWAUTHOR-LEGACY-FILLED", "mint-e34NewUserId", "e34NewUserIdMintOp"),
        ("iam-rbac-subjects", "RBACSUBJ-PROJ-LEGACYAUTHOR-SUBJECTS-FILLED", "mint-e34LegUserId", "e34LegUserIdMintOp"),
        ("iam-rbac-subjects", "RBACSUBJ-LISTBYROLE-OK", "mint-e33UserId", "e33UserIdMintOp"),
        ("iam-access-binding-redesign", "IAM-ACB-RD-REVOKE-SOFT-OK", "revoke-soft", "rdSoftRevokeOpId"),
        ("iam-access-binding-redesign", "IAM-ACB-RD-REGRANT-AFTER-REVOKE-OK", "rg-revoke", "rdAcbRgRevokeOpId"),
        ("iam-role", "IAM-ROL-CR-RULES-VERB-STAR-OK", "create-verb-star", "verbStarCreateOpId"),
        ("iam-role", "IAM-ROL-LSOP-NEG-PAGE-TOKEN-GARBAGE", "seed-lsop-role", "lsopTokCreateOpId"),
        ("iam-project", "IAM-PRJ-DL-AUTHZ-NONEMPTY-DENY-FIRST", "create-child-role-for-authz-first", "authzFirstRoleOpId"),
        ("iam-project", "IAM-PRJ-DL-STATE-REFUSAL-KEEPS-GRANTS", "create-child-role-keep-grants", "keepGrantsRoleOpId"),
        ("iam-membership-read", "IAM-ID2-INVITED-PENDING-OK", "invite-fresh-person", "mbrInvOp"),
        ("iam-membership-mine", "IAM-ID2-MINE-PAGINATION", "account-a-admin-invites-the-person", "mineAInvOp"),
    ]
    for collection, case_id, name, op_var in observed:
        module = gen.load_cases_module(gen.CASES_DIR / f"{collection}.py", gen._INJECTED,
                                       before=gen._reset_step_name_counters)
        guard = f"pm.environment.get({gen.js_str(op_var)})"
        matching = [(case.id, _script(item, "test")) for case in module.CASES
                    for item in _items(case).values() if item["request"]["method"] == "GET"
                    and guard in _script(item, "test")
                    and "the operation was not applied; submit a new request" in _script(item, "test")]
        assert len(matching) == 1 and matching[0][0] == case_id
        case = next(case for case in module.CASES if case.id == case_id)
        steps = [item for bare, item in _items(case).items() if bare == name or bare.startswith(f"{name}-rya")]
        assert len(steps) == 1 and steps[0]["request"]["method"] == "POST"
        assert f"setNextRequest({gen.js_str(steps[0]['name'])})" in matching[0][1]
        if collection == "iam-membership-read" or (collection == "iam-rbac-subjects" and name.startswith("mint-")):
            assert gen._url_raw(steps[0]).endswith("/iam/v1/memberships")
            account = "ceremonyAccountId" if collection == "iam-membership-read" else "accountAId"
            assert "!j.metadata" in _script(steps[0], "test")
            for receipt in ("j.id === expected && j.id !== retired", "j.response === undefined",
                            "type.googleapis.com/google.protobuf.Empty", "Object.keys(j.response).length === 2"):
                assert receipt in matching[0][1]
            lookups = _items(case)
            subject = lookups[name + "-read-subject"]
            member = lookups[name + "-read-membership"]
            assert "/iam/v1/users?accountId={{" + account + "}}" in gen._url_raw(subject)
            assert "row.email.toLowerCase() === requested.toLowerCase()" in _script(subject, "test")
            assert "/iam/v1/accounts/{{" + account + "}}/memberships?" in gen._url_raw(member)
            for receipt in ("row.state === 'PENDING'", "row.accountId === account", "row.userId === candidate",
                            "rows.length === 1", "operation === pm.environment.get", "row.userId"):
                assert receipt in _script(member, "test")
        if collection == "iam-membership-mine":
            for receipt in ("j.id === expected && j.id !== retired", "j.response === undefined",
                            "!retired", "type.googleapis.com/google.protobuf.Empty"):
                assert receipt in matching[0][1]
            listed = _script(_items(case)[name + "-read-subject"], "test")
            verified = _script(_items(case)[name + "-read-membership"], "test")
            assert "row.id === pm.environment.get('ceremonyUserId')" in listed
            assert "row.inviteStatus === 'ACTIVE'" in listed
            assert "pm.environment.get('accountAId')" in verified
            assert "row.accountId === account && row.userId === candidate && row.state === 'ACTIVE'" in verified


def test_creation_publishes_only_after_matching_history():
    import json
    import subprocess

    request = gen.Step(name="seed", method="POST", path="/iam/v1/projects", auth="jwtAccountAdminA",
                       body={"accountId": "{{accountAId}}", "name": "new-{{runId}}"})
    steps = gen.confirmed_creation(request, gen.assert_op_success(auth=request.auth), result_var="projectId")
    assert len(steps) == 4 and all(s.auth == request.auth for s in steps)
    assert steps[2].path == "/iam/v1/projects?accountId={{accountAId}}&filter=name%3D%22new-{{runId}}%22"
    assert steps[3].path == "/iam/v1/projects/{{projectIdListedCandidate}}/operations"
    scripts = ["\n".join(steps[0].pre_script)] + ["\n".join(s.test_script) for s in steps[1:]]
    driver = r"""
const assert = require('node:assert/strict');
const [start, poll, lookup, history] = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const env = new Map([['accountAId','acc1'],['runId','123']]);
function execute(script, data, status=200) {
  let failed = false;
  const pm = {
    info: {requestName:'create'},
    variables:{replaceIn:v=>v.replace(/\{\{(\w+)\}\}/g,(_,key)=>env.get(key))},
    response:{code:status,json:()=>data},
    environment:{get:k=>env.get(k),set:(k,v)=>env.set(k,v),unset:k=>env.delete(k)},
    test:(_,fn)=>{try {fn();} catch { failed=true; }},
    expect:v=>({to:{eql:w=>assert.equal(v,w)}}),
    execution:{setNextRequest:()=>assert.fail('unexpected retry')},
  };
  new Function('pm',script)(pm);
  return !failed;
}
const ok={id:'iop7',done:true,response:{'@type':'type.googleapis.com/google.protobuf.Empty',value:{}}};
const row={id:'prj7',accountId:'acc1',name:'new-123'};
const created={...ok,description:'Create',createdAt:'2026-01-01T00:00:00Z'};
const reset=()=>{
  env.set('projectId','stale');env.set('projectIdListedCandidate','stale');
  env.set('projectIdConfirmedOperation','iop7');
  assert(execute(start,{}));env.set('opId','iop7');
  for(const key of ['projectId','projectIdListedCandidate','projectIdConfirmedOperation']) assert(!env.has(key));
};
for(const bad of [{...ok,id:'iop8'},{...ok,metadata:{projectId:'prj7'}},
                  {...ok,response:{...ok.response,id:'prj7'}},{id:'iop7',done:true,error:{code:9}}]){
  reset();assert(!execute(poll,bad));assert(!env.has('projectIdConfirmedOperation'));
  assert(!execute(lookup,{projects:[row]}));assert(!env.has('projectIdListedCandidate'));
}
reset();assert(execute(poll,ok));
for(const [page,status] of [[{projects:[row,row]},200],[{projects:[row],nextPageToken:'more'},200],
                            [{projects:[row]},403],[{projects:[{...row,id:'usr7'}]},200]]){
  assert(!execute(lookup,page,status));assert(!env.has('projectIdListedCandidate'));
}
for(const wrong of [{...row,name:'not-it'},{...row,accountId:'acc2'}]){
  env.set('projectIdReadAttempts','30');
  assert(!execute(lookup,{projects:[wrong]}));assert(!env.has('projectIdListedCandidate'));
}
for(const operations of [[],[created,created],[{...created,id:'iop8'}],[{...created,done:false}],
                         [{...created,description:'Update'}],[{...created,principalId:'usr1'}],
                         [{...created,metadata:{}}],[{...created,error:{code:9}}],[created]]){
  reset();assert(execute(poll,ok));assert(execute(lookup,{projects:[row]}));
  assert.equal(env.get('projectIdListedCandidate'),'prj7');assert(!env.has('projectId'));
  const good=operations.length===1 && operations[0]===created;
  assert.equal(execute(history,{operations}),good);
  assert.equal(env.get('projectId'),good?'prj7':undefined);
  assert(!env.has('projectIdListedCandidate'));assert(!env.has('projectIdConfirmedOperation'));
}
"""
    subprocess.run(["node", "-e", driver], input=json.dumps(scripts), text=True, timeout=15, check=True)


def test_refused_project_delete_requires_a_committed_child_and_grant():
    module = gen.load_cases_module(gen.CASES_DIR / "iam-project.py", gen._INJECTED,
                                   before=gen._reset_step_name_counters)
    items = _items(next(c for c in module.CASES if c.id == "IAM-PRJ-DL-STATE-REFUSAL-KEEPS-GRANTS"))
    create = _script(items["create-child-role-keep-grants"], "test")
    assert "pm.environment.set('keepGrantsRoleId'" not in create
    receipt = _script(items["assert-op-success #2"], "test")
    for check in ("j.id === expected && j.id !== retired", "!retired", "j.response === undefined",
                  "j.error.code === 10", "type.googleapis.com/google.protobuf.Empty"):
        assert check in receipt
    for name, result, selection in [
        ("create-child-role-keep-grants", "keepGrantsRoleId", ('"projectId": "{{keepGrantsProjectId}}"',
                                                             '"name": "prj_keepgrants_{{runId}}"')),
        ("grant-on-host-project", "keepGrantsAcbId", ('"scopeId": "{{keepGrantsProjectId}}"',
                                                     '"subjectId": "{{svaAId}}"', '"scopeType": "iam.project"',
                                                     '"roleId":', "row.status === 'ACTIVE'", "row.target?.allInScope")),
    ]:
        lookup = _script(items[name + "-read-created"], "test")
        history = _script(items[name + "-verify-creation"], "test")
        assert all(field in lookup for field in selection)
        assert "rows.length === 1" in lookup and "!page.nextPageToken" in lookup
        assert "row.id === operation" in history and "record.description === 'Create'" in history
        assert f"if (committed) pm.environment.set('{result}', candidate)" in history
    grant = _script(items["grant-on-host-project"], "prerequest")
    delete = _script(items["delete-refused-by-nonempty"], "prerequest")
    for guard in (grant, delete):
        assert guard.index("pm.environment.unset('opId')") < guard.index("if (!pm.environment.get('keepGrantsRoleId'))")
        assert "pm.expect.fail('keepGrantsRoleId was not confirmed')" in guard
    assert "pm.expect.fail('keepGrantsAcbId was not confirmed')" in delete


def test_1251_account_delete_and_project_create_retry_only_a_confirmed_rollback():
    import re
    import subprocess

    driver = r"""
const assert = require('node:assert/strict');
const {submit, poll, confirm, check, history, op, cap, receipt} = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const env = new Map();
const replaceIn = text => text.replace(/\{\{(\w+)\}\}/g, (literal, key) => env.get(key) ?? literal);
function run(step, body, code=200) {
  const out = {next:null, errors:[], skipped:false};
  let time = 0;
  const pm = {
    info: {requestName:step.name},
    variables: {get:k=>env.get(k), has:k=>env.has(k), replaceIn},
    request: {url:step.url, headers:{upsert:()=>{}}},
    response: {code, json:()=>{if (body === undefined) throw new Error('invalid JSON'); return body;},
               text:()=>JSON.stringify(body)},
    environment: {get:k=>env.get(k), set:(k,v)=>env.set(k,v), unset:k=>env.delete(k)},
    execution: {setNextRequest:n=>{out.next=n;}, skipRequest:()=>{out.skipped=true;}},
    test: (name, fn) => {try {fn();} catch (error) {out.errors.push(name + ': ' + error.message);}},
    expect: Object.assign(v=>({to:{eql:w=>assert.deepEqual(v,w), match:r=>assert.match(v,r),
      be:{a:t=>assert.equal(typeof v,t), oneOf:values=>assert(values.includes(v))}}}), {fail:assert.fail}),
  };
  for (const script of [step.pre, step.test]) {
    if (!out.skipped) new Function('pm','Date',script)(pm,{now:()=>time+=500});
  }
  return out;
}
const ok = next => ({next, errors:[], skipped:false});
function reject(result) {
  assert.equal(result.next,null);
  assert(result.errors.length > 0);
}
const error = {code:10, message:'conflicting concurrent change, the operation was not applied; submit a new request',
               details:[]};
const {response, ...publicFields} = receipt;
const pending = id => ({...publicFields, id, done:false});
const aborted = id => ({...publicFields, id, done:true, error});
const success = id => ({...receipt, id});
const start = () => {
  env.clear();
  for (const [k,v] of Object.entries({ownRestBaseUrl:'http://own', baseUrl:'http://gateway', runId:'1251',
    aid30Xg:'godjee-aid30', accountAId:'acc1', jwtAccountAdminA:'token', jwtHumanAidAdm30:'token',
    jwtHumanAidAdm30StepUp:'stepup', keepGrantsProjectId:'stale', [op]:'iopstale'})) env.set(k,v);
  assert.deepEqual(run(submit,pending('iop1')),ok(null));
  assert.equal(env.get(op),'iop1');
};
const observe = (body,status) => run(poll,body,status);
const rollback = () => assert.deepEqual(observe(aborted('iop1')),ok(submit.name));
start();
assert.deepEqual(observe(success('iop1')),ok(null));
start();
assert.deepEqual(observe(pending('iop1')),ok(poll.name));
rollback();
assert.deepEqual(run(submit,pending('iop2')),ok(null));
assert.equal(env.get(op),'iop2');
assert.deepEqual(observe(success('iop2')),ok(null));
if (history) {
  reject(run(confirm, aborted('iop2')));
  reject(run(confirm, success('iop1')));
  reject(run(confirm, pending('iop2')));
  assert.deepEqual(run(confirm, success('iop2')),ok(null));
  const row = {id:'prj1',accountId:'acc1',name:'prjkeepgrants-1251'};
  assert(!env.has('keepGrantsProjectId'));
  reject(run(check,{projects:[row,{...row,id:'prj2'}]}));
  assert.deepEqual(run(check,{projects:[row]}),ok(null));
  reject(run(history,{operations:[{...success('iop1'),description:'Create',createdAt:'2026-01-01T00:00:00Z'}]}));
  assert(!env.has('keepGrantsProjectId'));
  assert.deepEqual(run(confirm,success('iop2')),ok(null));
  assert.deepEqual(run(check,{projects:[row]}),ok(null));
  assert.deepEqual(run(history,{operations:[{...success('iop2'),description:'Create',createdAt:'2026-01-01T00:00:00Z'}]}),ok(null));
  assert.equal(env.get('keepGrantsProjectId'),'prj1');
} else {
  reject(run(check,{id:'godjee-aid30'}));
  assert.deepEqual(run(check,{code:5,message:'Account godjee-aid30 not found'},404),ok(null));
}

for (const [body,status] of [
  [aborted('iop2'),200], [aborted('iop1'),503], [aborted('iop1'),404], [undefined,200],
  [{...aborted('iop1'),done:false},200], [{...aborted('iop1'),done:'true'},200],
  [{...aborted('iop1'),response:null},200], [{...aborted('iop1'),metadata:{}},200],
  [{...aborted('iop1'),error:{...error, code:9}},200],
  [{...aborted('iop1'),error:{...error, code:'10'}},200],
  [{...aborted('iop1'),error:{...error, details:[{}]}},200],
  [{...aborted('iop1'),error:{...error, message:'conflicting concurrent change, retry the request'}},200],
  [{...aborted('iop1'),error:{...error, message:error.message+'!'}},200],
  [{...success('iop1'),error:null},200],
  [{...success('iop1'),response:{...response,value:{id:'provisional'}}},200],
]) {
  start();
  reject(observe(body,status));
  if (history) assert(!env.has('keepGrantsProjectId'));
}
for (const [body,status] of [[pending('iop1'),200],[pending('iop2'),404],[pending('iop2'),403],
                            [{code:10,message:error.message},409],[{done:false},200],[undefined,200]]) {
  start();
  rollback();
  reject(run(submit,body,status));
  assert(!env.has(op));
  assert(observe(success('iop1')).skipped);
}
for (const invalid of [aborted('iop2'),success('iop1')]) {
  start();
  rollback();
  assert.deepEqual(run(submit,pending('iop2')),ok(null));
  reject(observe(invalid));
}
start();
for (let i=0; i<cap; i++) assert.deepEqual(observe(pending('iop1')),ok(poll.name));
reject(observe(aborted('iop1')));
start();
for (let i=1; i<cap; i++) assert.deepEqual(observe(pending('iop1')),ok(poll.name));
rollback();
assert.deepEqual(run(submit,pending('iop2')),ok(null));
reject(observe(pending('iop2')));
"""
    scenarios = [
        ("iam-account", "IAM-ACC-ID-30", "delete-xg", "delete-xg-await", "xg-is-gone", None),
        ("iam-project", "IAM-PRJ-DL-STATE-REFUSAL-KEEPS-GRANTS", "create-grants-host-project", "poll-op",
         "create-grants-host-project-read-created", "create-grants-host-project-verify-creation"),
    ]
    fixture = Path(__file__).resolve().parents[3] / "internal/repo/kaname/pg/testdata/operation_success.json"
    wire_receipt = json.loads(fixture.read_text())
    failures = []
    for collection, case_id, submit, poll, check, history in scenarios:
        module = gen.load_cases_module(gen.CASES_DIR / f"{collection}.py", gen._INJECTED,
                                       before=gen._reset_step_name_counters)
        items = _items(next(case for case in module.CASES if case.id == case_id))

        def script(name):
            item = items[name]
            return {"name": item["name"], "url": gen._url_raw(item),
                    "pre": _script(item, "prerequest"), "test": _script(item, "test")}

        receipt = script(poll)
        op = re.search(r"/operations/\{\{(\w+)\}\}", receipt["url"])[1]
        scripts = {"submit": script(submit), "poll": receipt, "check": script(check),
                   "history": script(history) if history else None, "op": op, "cap": gen.POLL_CAP,
                   "confirm": script("assert-op-success") if history else None, "receipt": wire_receipt}
        proc = subprocess.run(["node", "-e", driver], input=json.dumps(scripts), text=True,
                              capture_output=True, timeout=15)
        if proc.returncode:
            failures.append(f"{case_id}: {proc.stderr}")
    assert not failures, "\n".join(failures)


def test_visibility_fixtures_retry_only_rolled_back_creates_and_finish_before_parity_bindings():
    fixture = gen.load_cases_module(gen.CASES_DIR / "rbac-visibility-set.py", gen._INJECTED,
                                    before=gen._reset_step_name_counters)
    for kind, stem, field, count in (("Group", "stgr", "groupId", 10),
                                     ("ServiceAccount", "stsa", "serviceAccountId", 10),
                                     ("Role", "strl", "roleId", 8)):
        seen = 0
        for case in fixture.CASES:
            items = _items(case)
            order = list(items)
            for i, name in enumerate(order):
                if not name.startswith("create-" + stem) or name.endswith(("-read-created", "-verify-creation")):
                    continue
                seen += 1
                create = items[name]
                assert "_provisionalIds" not in _script(create, "test")
                assert "!j.metadata" in _script(create, "test")
                assert f"Create{kind}Metadata" not in _script(create, "test")
                poll = _script(items[order[i + 1]], "test")
                assert f"setNextRequest({gen.js_str(create['name'])})" in poll
                for check in ("j.id === expected && j.id !== retired", "!retired", "j.response === undefined",
                              "j.error.code === 10", "type.googleapis.com/google.protobuf.Empty"):
                    assert check in poll
                assert f"j.metadata.{field}" not in poll
                assert order[i + 2:i + 4] == [name + "-read-created", name + "-verify-creation"]
                assert "record.description === 'Create'" in _script(items[order[i + 3]], "test")
        assert seen == count
    for kind, prefix in (("GRP", "setGrp"), ("SVA", "setSva")):
        case = next(case for case in fixture.CASES if case.id == f"IAM-SET-{kind}-LIST-READ-PARITY")
        items = _items(case)
        order = list(items)
        for arm in ("Vl", "Vc"):
            role = f"{prefix}{arm}Role"
            create, poll = items[f"create-{role}"], items[f"poll-{role}Op"]
            assert order.index(f"create-{role}") < order.index(f"poll-{role}Op") < order.index("grant-bylabel")
            assert "_provisionalIds" not in _script(create, "test")
            assert f"setNextRequest({gen.js_str(create['name'])})" in _script(poll, "test")
            assert order.index(f"create-{role}-verify-creation") < order.index("grant-bylabel")
            assert "row.id === operation" in _script(items[f"create-{role}-verify-creation"], "test")
    project = next(case for case in fixture.CASES if "create-suite-account" in _items(case))
    items = _items(project)
    history = "create-suite-account-verify-creation"
    child = "create-suite-account-read-default-project"
    assert list(items).index(history) + 1 == list(items).index(child)
    assert "defaultProjectId" not in _script(items["create-suite-account"], "test")
    assert "/projects?accountId={{visSetAcct}}&filter=name%3D%22default%22" in gen._url_raw(items[child])
    assert "rows[0].accountId === account" in _script(items[child], "test")
    assert "pm.environment.set('visSetDefPrj', rows[0].id)" in _script(items[child], "test")
    assert any("{{visSetDefPrj}}" in gen._url_raw(item) and item['request']['method'] == "DELETE"
               for item in items.values())


def test_gdu_positive_bindings_share_one_resubmission_each_and_denials_stay_single():
    module = gen.load_cases_module(gen.CASES_DIR / "iam-grant-delegation.py", gen._INJECTED,
                                   before=gen._reset_step_name_counters)
    expected = {
        "gde3-grant", "gde5-bd-grant", "gde5-bd2-grant", "gde5-bp-grant", "gde5-bo-grant",
        "gdgroupallow-grant-group", "IAM-GDU-OWNER-UPDATE-ALLOWED-grant-E-admin",
        *(f"IAM-GDU-{name}-B0" for name in (
            "EXPAND-ROLE-ALLOWED", "EXPAND-TARGET-ALLOWED", "EXPAND-SUBJECT-ALLOWED",
            "NARROW-ROLE-DENIED", "CROSS-MODULE-TARGET-DENIED", "EMPTY-SUBJECT-DENIED",
            "OWNER-UPDATE-ALLOWED", "OWNER-UPDATE-ALLOWED-creator-E", "DELEGATE-UPDATE-DENIED",
            "ANONYMOUS-DENIED", "ACR1-DENIED", "MACHINE-AUTHORITY-DENIED", "REPEAT-UNCHANGED",
            "REVOKED-UPDATE-DENIED",
        )),
        *(f"IAM-GDU-EXPAND-{axis}-ALLOWED-same-grant" for axis in ("ROLE", "TARGET", "SUBJECT")),
    }
    expected_denials = {"gde4-grant-admin", "gdgroupdeny-grant-group",
                        *(f"IAM-GDU-EXPAND-{axis}-ALLOWED-grant-denied" for axis in ("ROLE", "TARGET", "SUBJECT"))}
    positive, denials, retry_vars = set(), set(), set()
    for case in module.CASES:
        items = _items(case)
        for name, item in items.items():
            if item["request"]["method"] != "POST" or not gen._url_raw(item).endswith("/iam/v1/accessBindings"):
                continue
            submit = _script(item, "test")
            jump = f"setNextRequest({gen.js_str(item['name'])})"
            completions = [_script(other, "test") for other in items.values() if jump in _script(other, "test")]
            if name in expected_denials:
                denials.add(name)
                assert "status 403" in submit and "setNextRequest" not in submit and not completions
                continue
            assert name in expected and name not in positive
            positive.add(name)
            retry_key = name.replace("-", "_") + "OpIdResubmitted"
            assert retry_key not in retry_vars
            retry_vars.add(retry_key)
            retry_var, pending = gen.js_str(retry_key), gen.js_str(retry_key + "Pending")
            assert f"pm.environment.get({retry_var})" in submit
            assert f"pm.environment.set({retry_var}, '1')" in submit
            assert f"pm.environment.unset({pending})" in _script(item, "prerequest")
            assert "'conflicting concurrent change, retry the request'" in submit
            assert "j.response === undefined" in submit and "SQLSTATE" not in submit
            assert len(completions) == 1
            terminal = completions[0]
            assert "the operation was not applied; submit a new request" in terminal
            assert f"const retired = pm.environment.get({retry_var})" in terminal
            assert f"pm.environment.set({retry_var}, j.id)" in terminal
            assert f"pm.environment.unset({retry_var})" in terminal
            assert "j.response.id" not in terminal and "j.metadata.accessBindingId" not in terminal
            observed = _script(items[name + "-read-created"], "test")
            if name + "-before-grant" in items:
                before = _script(items[name + "-before-grant"], "test")
                assert "rows.length === 0" in before and "submitted === pm.environment.get" in observed
                assert "rows.length === 1" in observed and "rows[0].delegationId === delegation" in observed
                assert "operation === pm.environment.get" in observed
            else:
                assert "row.id === operation" in _script(items[name + "-verify-creation"], "test")

    assert positive == expected and denials == expected_denials
    role_case = next(case for case in module.CASES if case.id == "IAM-GDU-EXPAND-ROLE-ALLOWED")
    assert any("IAM-GDU-EXPAND-ROLE-ALLOWED-Revoke" in _script(item, "test")
               and "the operation was not applied; submit a new request" in _script(item, "test")
               for item in _items(role_case).values())


def test_group_delegation_twins_create_the_group_before_delegation():
    module = gen.load_cases_module(gen.CASES_DIR / "iam-grant-delegation.py", gen._INJECTED,
                                   before=gen._reset_step_name_counters)
    twins = {"gdgroupdeny": "IAM-GD-1011-GROUP-CONTAINS-DELEGATE-DENIED",
             "gdgroupallow": "IAM-GD-1011-GROUP-WITHOUT-DELEGATE-ALLOWED"}
    for prefix, case_id in twins.items():
        case = next(case for case in module.CASES if case.id == case_id)
        items = _items(case)
        create = f"{prefix}-create-group"
        poll = f"{prefix}-poll-group"
        delegation = f"{prefix}-create-delegation"
        listed, history = create + "-read-created", create + "-verify-creation"
        assert list(items)[:5] == [create, poll, listed, history, delegation]
        assert "group fixture committed" in _script(items[delegation], "prerequest")
        completion = _script(items[poll], "test")
        assert f"setNextRequest({gen.js_str(items[create]['name'])})" in completion
        assert "const retired = pm.environment.get(" in completion
        assert "type.googleapis.com/google.protobuf.Empty" in completion
        assert '"accountId": "{{accountAId}}"' in _script(items[listed], "test")
        assert "rows.length === 1" in _script(items[listed], "test")
        proof = _script(items[history], "test")
        assert "row.id === operation" in proof and "record.description === 'Create'" in proof
        assert f"if (committed) pm.environment.set('{prefix}Group', candidate)" in proof
        if prefix == "gdgroupdeny":
            denial = _script(items[f"{prefix}-grant-group"], "test")
            assert "status 403" in denial and "setNextRequest" not in denial


def test_gdu_b0_checks_each_field_and_validates_the_projection_timestamp_separately():
    import subprocess

    module = gen.load_cases_module(gen.CASES_DIR / "iam-grant-delegation.py", gen._INJECTED,
                                   before=gen._reset_step_name_counters)
    case = next(case for case in module.CASES if case.id == "IAM-GDU-EXPAND-ROLE-ALLOWED")
    scripts = {suffix: "\n".join(next(step.test_script for step in case.steps
                                    if step.name == f"{case.id}-{suffix}"))
               for suffix in ("B0-save", "PATCH-B0", "B0-after-grant", "B0-still-allowed")}
    assert "собственный точный effective verdict" in scripts["B0-still-allowed"]
    driver = r"""
const vm = require('node:vm');
const assert = require('node:assert/strict');
const scripts = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const env = new Map();
const binding = {id: 'acbB0', status: 'ACTIVE', expiresAt: null, revokedAt: null,
  roleId: 'rol1', delegationId: 'gdl1', deletionProtection: true,
  target: {resources: {resources: [{type: 'registry.registries', id: 'reg1'}]}},
  materializedAt: null};
function call(step, payload, raw = JSON.stringify(payload)) {
  const checks = [];
  const pm = {
    response: {code: 200, json: () => JSON.parse(raw), text: () => raw},
    environment: {get: k => env.get(k), set: (k, val) => env.set(k, val)},
    test(name, fn) {try {fn(); checks.push(true);} catch {checks.push(false);}},
    expect(actual) {
      const eql = expected => assert.deepEqual(JSON.parse(JSON.stringify(actual)),
                                               JSON.parse(JSON.stringify(expected)));
      return {to: {eql, deep: {eql}}};
    }
  };
  vm.runInNewContext(scripts[step], {pm});
  return checks;
}
const before = '\n' + JSON.stringify(binding, null, 2);
assert.deepEqual(call('B0-save', binding, before), [true, true]);
assert.equal(env.get('gduB0Before'), before);
const converged = {...binding, materializedAt: '2026-12-02T04:48:38Z'};
assert.deepEqual(call('PATCH-B0', converged), [true, true, true]);
assert.deepEqual(call('B0-after-grant', {...converged, materializedAt: '2026-12-02T04:48:39.123456Z'}),
  [true, true, true]);
assert.deepEqual(call('B0-after-grant', {...converged, materializedAt: 'not a timestamp'}),
  [true, false, true]);
assert.deepEqual(call('B0-after-grant', {...converged, materializedAt: '2026-02-31T12:00:00Z'}),
  [true, false, true]);
for (const changed of [{target: {allInScope: {}}}, {status: 'REVOKED'},
                       {expiresAt: '2026-12-03T00:00:00Z'}, {delegationId: 'gdl2'}]) {
  assert.deepEqual(call('PATCH-B0', {...converged, ...changed}), [true, true, false]);
}
"""
    proc = subprocess.run(["node", "-e", driver], input=json.dumps(scripts),
                          capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, proc.stderr


def test_esc_fixture_nine_role_names_obey_the_custom_role_contract():
    import re

    fixture = _esc_fixture()
    names = [step.body["name"] for case in fixture.CASES for step in case.steps
             if step.method == "POST" and step.path == "/iam/v1/roles"]
    assert len(names) == len(set(names)) == 9
    for name in names:
        assert re.fullmatch(r"[a-z][a-z0-9_]{0,40}",
                            name.replace("{{runId}}", "r0123456789")), name


def _esc_fixture_flow(steps, missing):
    import subprocess

    case = gen.Case(id="T-ESC-FIXTURE", title="t", classes=["SEC"],
                    priority="P0", steps=steps)
    payload = {"items": list(_items(case).values()), "missing": missing, "operation": steps[-1].op_var}
    driver = r"""
const assert = require('assert');
const vm = require('vm');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const env = new Map([['opId', 'previous-owner-op'],
  ['jwtAccountAdminAStepUp', 'owner-token'], ['jwtHumanEscStepUp', 'human-token'],
  ['ownRestBaseUrl', 'https://own.invalid'], ['baseUrl', 'https://own.invalid']]);
env.set(input.operation, 'previous-owner-op');
if (!input.missing) env.set('escRole', 'current-role');
const requests = [], failures = [], passed = [];
const replace = text => text.replace(/\{\{(\w+)\}\}/g,
  (whole, key) => env.has(key) ? env.get(key) : whole);
for (const item of input.items) {
  let skipped = false;
  const pm = {
    environment: {get: k => env.get(k), set: (k,v) => env.set(k,v),
      unset: k => env.delete(k)},
    variables: {get: k => env.get(k), has: k => env.has(k), replaceIn: replace},
    request: {url: item.request.url.raw,
      body: item.request.body, headers: {upsert() {}, remove() {}}},
    info: {requestName: item.name},
    execution: {skipRequest() {skipped = true;}, setNextRequest() {
      throw Error('unexpected retry');}},
    response: {code: 200, json: () => item.request.method === 'GET'
      ? {id: 'current-op', done: true, response: {'@type':'type.googleapis.com/google.protobuf.Empty',value:{}}}
      : {id: 'current-op'}, text: () => '{}'},
    test(name, fn) {try {fn(); passed.push(name);} catch (e) {
      failures.push(name);}},
    expect(value) {return {to: {eql: expected =>
      assert.deepStrictEqual(value, expected)}};}
  };
  pm.expect.fail = message => {throw Error(message);};
  const run = listen => {
    for (const event of item.event || []) if (event.listen === listen)
      vm.runInNewContext('(function(){\n' + event.script.exec.join('\n') + '\n})()',
        {pm, setTimeout() {}}, {timeout: 1000});
  };
  run('prerequest');
  if (!skipped) {requests.push(replace(pm.request.url.toString())); run('test');}
}
process.stdout.write(JSON.stringify({requests, failures, passed, opId: env.get(input.operation) || null,
  legacyOpId: env.get('opId') || null, captured: env.get('escCaptured') || null}));
"""
    proc = subprocess.run(["node", "-e", driver], input=json.dumps(payload),
                          capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def _esc_missing_resource_failure_reasons(operation="opId", readers=2):
    # Мутация называет отсутствующий ресурс, читатели — пустую операцию.
    missing_resource = "предусловие: {{escRole}} не было захвачено — запрос не отправлен"
    missing_operation = [
        f"operation id {operation} was captured (the mutation returned an Operation)",
        f"предусловие: {{{{{operation}}}}} не было захвачено — запрос не отправлен",
    ]
    return [missing_resource, *(missing_operation * readers)]


def test_esc_fixture_skipped_human_mutation_does_not_poll_the_owner_operation():
    fixture = _esc_fixture()
    result = _esc_fixture_flow(fixture.mutation(
        "control", "/iam/v1/roles/{{escRole}}", {"updateMask": "description"},
        fixture.HUMAN, capture="escCaptured", method="PATCH"), missing=True)
    assert result["requests"] == []
    assert result["opId"] is None and result["captured"] is None
    assert result["failures"] == _esc_missing_resource_failure_reasons(), result
    assert result["passed"] == []


def test_esc_fixture_skipped_owner_cleanup_cannot_confirm_a_previous_success():
    fixture = _esc_fixture()
    result = _esc_fixture_flow(fixture.remove(
        "/iam/v1/roles", "escRole"), missing=True)
    assert result["requests"] == []
    assert result["opId"] is None
    assert result["legacyOpId"] == "previous-owner-op"
    assert result["failures"] == _esc_missing_resource_failure_reasons("delete_escRoleOpId", readers=1), result
    assert result["passed"] == []


def test_esc_fixture_success_captures_only_its_own_operation_and_resource():
    fixture = _esc_fixture()
    result = _esc_fixture_flow(fixture.mutation(
        "control", "/iam/v1/roles/{{escRole}}", {"updateMask": "description"},
        fixture.HUMAN, capture="escCaptured", method="PATCH"), missing=False)
    assert len(result["requests"]) == 3
    assert all("current-op" in url for url in result["requests"][1:])
    assert result["opId"] == "current-op"
    assert result["captured"] == "current-role"
    assert result["failures"] == []


def test_invitation_publishes_only_a_confirmed_member_in_the_requested_account():
    import json
    import subprocess

    request = gen.Step(name="invite", method="POST", path="/iam/v1/memberships", auth="jwtAccountAdminA",
                       body={"accountId": "{{accountAId}}", "email": "{{email}}"})
    poll = gen.Step(name="check", method="GET", path="/operations/{{opId}}", auth=request.auth)
    steps = gen.confirmed_invitation(request, poll, result_var="confirmed", same_as="known", active=True)
    assert len(steps) == 4 and all(s.auth == request.auth for s in steps)
    assert steps[2].path == "/iam/v1/users?accountId={{accountAId}}&filter=email%3D%22{{email}}%22"
    assert steps[3].path == "/iam/v1/accounts/{{accountAId}}/memberships?filter=userId%3D%22{{opIdCandidate}}%22"
    scripts = ["\n".join(steps[0].pre_script)] + ["\n".join(s.test_script) for s in steps[1:]]
    driver = r"""
const assert = require('node:assert/strict');
const [start, poll, lookup, membership] = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const env = new Map([['accountAId','acc1'],['email','Invite@example.org'],['known','usr1']]);
function execute(script, data) {
  let failed = false;
  const pm = {
    variables:{replaceIn:v=>v.replace(/\{\{(\w+)\}\}/g,(_,key)=>env.get(key))},
    response:{code:200,json:()=>data},
    environment:{get:k=>env.get(k),set:(k,v)=>env.set(k,v),unset:k=>env.delete(k)},
    test:(_,fn)=>{try {fn();} catch { failed=true; }},
    expect:v=>({to:{eql:w=>assert.equal(v,w)}}),
  };
  new Function('pm',script)(pm);
  return !failed;
}
const ok={id:'iop7',done:true,response:{'@type':'type.googleapis.com/google.protobuf.Empty',value:{}}};
const user={id:'usr1',email:'invite@example.org',inviteStatus:'ACTIVE',accountId:'other-home'};
const row={id:'mbr-01',accountId:'acc1',userId:'usr1',state:'ACTIVE'};
function reset(){
  for (const k of ['opId','opIdCommitted','opIdCandidate','confirmed']) env.set(k,'old');
  assert(execute(start,{}));
  for (const k of ['opId','opIdCommitted','opIdCandidate','confirmed']) assert(!env.has(k));
  env.set('opId',ok.id);
}
for (const wrong of [{id:'iop8'},{done:false},{metadata:{userId:'usr1'}},{response:{...ok.response,userId:'usr1'}}]) {
  reset();assert(!execute(poll,{...ok,...wrong}));
  assert(!execute(lookup,{users:[user]}));assert(!execute(membership,{memberships:[row]}));assert(!env.has('confirmed'));
}
for (const users of [[user,user],[{...user,id:'usr2'}],[{...user,email:'other'}],[{...user,inviteStatus:'PENDING'}]]) {
  reset();assert(execute(poll,ok));assert(!execute(lookup,{users}));
  assert(!execute(membership,{memberships:[row]}));assert(!env.has('confirmed'));
}
for (const members of [[row,row],[{...row,accountId:'acc2'}],[{...row,userId:'usr2'}],[{...row,state:'PENDING'}],[row]]) {
  reset();assert(execute(poll,ok));assert(execute(lookup,{users:[user]}));assert(!env.has('confirmed'));
  const good=members.length===1 && members[0]===row;
  assert.equal(execute(membership,{memberships:members}),good);
  assert.equal(env.get('confirmed'),good?'usr1':undefined);
  assert(!env.has('opIdCandidate'));
}
"""
    subprocess.run(["node", "-e", driver], input=json.dumps(scripts), text=True, timeout=15, check=True)


def test_grant_without_list_rights_requires_a_new_binding_observed_by_the_owner():
    import json
    import subprocess

    fixture = _esc_fixture()
    steps = fixture.mutation("wildcard-holder-grants", "/iam/v1/accessBindings", fixture.ve,
                             fixture.HUMAN, "escGranted")
    assert [s.auth for s in (steps[0], steps[-1])] == [fixture.OWNER, fixture.OWNER]
    assert steps[1].auth == fixture.HUMAN
    assert all(s.auth == gen.AUTH_INHERIT_OP for s in steps[2:-1])
    assert steps[0].path == steps[-1].path
    assert steps[0].path.startswith("/iam/v1/accessBindings:listBySubject?subjectType=service_account&")
    scripts = ["\n".join(steps[0].pre_script)] + ["\n".join(steps[i].test_script) for i in [0, -2, -1]]
    driver = r"""
const assert = require('node:assert/strict');
const [clear, before, poll, after] = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const env = new Map([['opId','iop1'],['gdRegistryProjectId','prj2'],['escGrantRole','rol1'],['escSa','sva3']]);
function execute(script, data) {
  let failed = false;
  const pm = {
    info: {requestName:'control'},
    response:{code:200,json:()=>data},
    environment:{get:k=>env.get(k),set:(k,v)=>env.set(k,v),unset:k=>env.delete(k)},
    test:(_,fn)=>{try {fn();} catch { failed=true; }},
    expect:v=>({to:{eql:w=>assert.equal(v,w)}}),
    execution:{setNextRequest:()=>assert.fail('unexpected retry')},
  };
  new Function('pm',script)(pm);
  return !failed;
}
const row={id:'acb1',roleId:'rol1',scopeId:'prj2',scopeType:'iam.project',status:'ACTIVE',
  target:{allInScope:{}}, subjectId:'sva3',subjectType:'service_account',
  subjects:[{id:'sva3',type:'SUBJECT_TYPE_SERVICE_ACCOUNT'}]};
const receipt={id:'iop1',done:true,response:{'@type':'type.googleapis.com/google.protobuf.Empty',value:{}}};
const typed={id:'iop1',done:true,response:{'@type':'type.googleapis.com/kaname.cloud.iam.v1.AccessBinding',...row},
  metadata:{'@type':'type.googleapis.com/kaname.cloud.iam.v1.CreateAccessBindingMetadata',accessBindingId:'acb1'}};
function check(initial, op, final, want) {
  env.set('escGranted','stale');
  assert(execute(clear,{}));assert(!env.has('escGranted'));
  const a=execute(before,initial), b=execute(poll,op);
  assert(!env.has('escGranted'));
  const c=execute(after,final);
  assert.equal(a && b && c,want);
  assert.equal(env.get('escGranted'),want?'acb1':undefined);
}
const empty={accessBindings:[]}, active={accessBindings:[row]};
for (const op of [receipt,typed]) {
  check(empty,op,active,true);check(active,op,active,false);
  check({...empty,nextPageToken:'x'},op,active,false);
  check(empty,op,{accessBindings:[row,row]},false);
  check(empty,{...op,id:'iop2'},active,false);
  for(const delta of [{status:'REVOKED'},{scopeId:'prj3'},{subjectId:'sva2'},{roleId:'rol9'},{subjects:[]},{target:{}}])
    check(empty,op,{accessBindings:[{...row,...delta}]},false);
}
check(empty,typed,{accessBindings:[{...row,id:'acb2'}]},false);
check(empty,{...typed,response:{...typed.response,roleId:'rol9'}},active,false);
"""
    subprocess.run(["node", "-e", driver], input=json.dumps(scripts), text=True, timeout=15, check=True)


def test_account_teardown_uses_only_a_committed_account_and_its_own_default_project():
    import json
    import subprocess

    request = gen.Step(name="setup", method="POST", path="/iam/v1/accounts", auth="jwtHumanTest",
                       body={"name": "account-{{runId}}"})
    poll = gen.Step(name="poll", method="GET", path="/operations/{{opId}}", auth=request.auth)
    steps = gen.confirmed_creation(request, poll, result_var="account", default_project_var="child")
    assert len(steps) == 5 and all(s.auth == request.auth for s in steps)
    unnamed = gen.confirmed_creation(
        gen.Step(name="unnamed", method="POST", path=request.path, auth=request.auth, body={}),
        poll, result_var="account", unnamed_owner="owner",
    )
    supplied = gen.confirmed_creation(
        gen.Step(name="supplied", method="POST", path=request.path, auth=request.auth, body={"id": "{{customId}}"}),
        poll, result_var="account", listed_checks=["pm.test('owner', () => pm.expect(r.ownerUserId).to.eql('usr1'));"],
    )
    assert supplied[2].path == "/iam/v1/accounts?filter=name%3D%22{{customId}}%22"
    scripts = ["\n".join(steps[0].pre_script)] + ["\n".join(step.test_script) for step in steps[1:]]
    scripts.extend("\n".join(flow[2].test_script) for flow in (unnamed, supplied))
    driver = r"""
const assert = require('node:assert/strict');
const [start, poll, lookup, history, child, unnamed, supplied] = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const env = new Map([['opId','iop7'],['runId','123']]);
function execute(script, data) {
  let failed = false;
  const pm = {
    variables:{replaceIn:v=>v.replace(/\{\{(\w+)\}\}/g,(_,key)=>env.get(key))},
    response:{code:200,json:()=>data},
    environment:{get:k=>env.get(k),set:(k,v)=>env.set(k,v),unset:k=>env.delete(k)},
    test:(_,fn)=>{try {fn();} catch { failed=true; }},
    expect:v=>({to:{eql:w=>assert.equal(v,w)}}),
    execution:{setNextRequest:()=>assert.fail('unexpected retry')},
  };
  new Function('pm',script)(pm);
  return !failed;
}
const row={id:'acc1',name:'account-123'};
const receipt={id:'iop7',done:true,response:{'@type':'type.googleapis.com/google.protobuf.Empty',value:{}}};
const typed={id:'iop7',done:true,response:{'@type':'type.googleapis.com/kaname.cloud.iam.v1.Account',...row},
             metadata:{'@type':'type.googleapis.com/kaname.cloud.iam.v1.CreateAccountMetadata',accountId:row.id,defaultProjectId:''}};
const created={...receipt,description:'Create',createdAt:'2026-01-02T03:04:05Z'};
const project={id:'prj1',accountId:'acc1',name:'default'};
function reset() {
  env.set('account','old');env.set('child','old');assert(execute(start,{}));
  assert(!env.has('child') && !env.has('account'));
}
for (const op of [receipt,typed]) {
  reset();assert(execute(poll,op));assert(execute(lookup,{accounts:[row]}));
  assert(!execute(history,{operations:[{...created,id:'iop8'}]}));
  assert(!execute(child,{projects:[project]}));assert(!env.has('child'));
  for(const rows of [[project,project],[{...project,name:'not-default'}],[{...project,accountId:'acc2'}],[project]]) {
    reset();assert(execute(poll,op));assert(execute(lookup,{accounts:[row]}));
    assert(!env.has('account'));assert(execute(history,{operations:[created]}));
    assert.equal(env.get('account'),row.id);
    const good=rows.length===1 && rows[0]===project;
    assert.equal(execute(child,{projects:rows}),good);
    assert.equal(env.get('child'),good?'prj1':undefined);
  }
}
const auto={id:'acc2',name:'acc2',ownerUserId:'usr1'},explicit={id:'office-a',name:'office-a',ownerUserId:'usr1'};
env.set('owner',auto.ownerUserId);env.set('customId',explicit.id);
for (const [selector, account] of [[unnamed,auto],[supplied,explicit]]) {
  for (const bad of [{...account,name:'other'}, {...account,id:'acc3'}]) {
    reset();assert(execute(poll,receipt));env.set('accountReadAttempts','30');
    assert(!execute(selector,{accounts:[bad]}));assert(!env.has('accountListedCandidate'));
  }
  reset();assert(execute(poll,receipt));env.set('accountReadAttempts','30');
  assert(!execute(selector,{accounts:[{...account,ownerUserId:'usr2'}]}));
  reset();assert(execute(poll,receipt));assert(execute(selector,{accounts:[account]}));
  assert(!env.has('account'));assert(execute(history,{operations:[created]}));
  assert.equal(env.get('account'),account.id);
}
reset();assert(!execute(poll,{...typed,metadata:{...typed.metadata,defaultProjectId:'prj2'}}));
reset();assert(execute(poll,typed));assert(!execute(lookup,{accounts:[{...row,id:'acc2'}]}));
assert(!env.has('accountListedCandidate'));
"""
    subprocess.run(["node", "-e", driver], input=json.dumps(scripts), text=True, timeout=15, check=True)


def test_binding_checks_subject_set_exact_resource_and_revoke_identity():
    import json
    import subprocess

    request = gen.Step(name="multi", method="POST", path="/iam/v1/accessBindings", auth="jwtAccountAdminA",
                       body={"scopeType": "iam.account", "scopeId": "{{accountAId}}", "roleId": "rol1",
                             "subjects": [{"id": "usr2", "type": "SUBJECT_TYPE_USER"},
                                          {"id": "grp3", "type": "SUBJECT_TYPE_GROUP"}],
                             "target": {"resources": {"resources": [{"type": "compute.instance",
                                                                    "id": "ins{{runId}}"}]}}})
    steps = gen.confirmed_creation(request, gen.assert_op_success(auth=request.auth), result_var="grant")
    assert steps[2].path == "/iam/v1/accessBindings?filter=role%3D%22rol1%22&pageSize=1000"
    assert all(step.auth == request.auth for step in steps)
    revoke, read = gen.confirmed_revoke(gen.assert_op_success(op_var="revOp"), op_var="revOp",
                                        binding_var="grant", result_var="revoked")
    assert read.path == "/iam/v1/accessBindings/{{grant}}" and read.auth == "jwtAccountAdminAStepUp"
    scripts = ["\n".join(step.test_script) for step in steps[1:]]
    scripts += ["\n".join(revoke.pre_script), "\n".join(revoke.test_script), "\n".join(read.test_script)]
    driver = r"""
const assert = require('node:assert/strict');
const [poll, lookup, history, clear, revoke, read] = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const env = new Map([['accountAId','acc1'],['runId','123']]);
function execute(script, data, status=200) {
  let failed = false;
  const pm = {
    info: {requestName:'create'},
    variables:{replaceIn:v=>v.replace(/\{\{(\w+)\}\}/g,(_,key)=>env.get(key))},
    response:{code:status,json:()=>data},
    environment:{get:k=>env.get(k),set:(k,v)=>env.set(k,v),unset:k=>env.delete(k)},
    test:(_,fn)=>{try {fn();} catch { failed=true; }},
    expect:v=>({to:{eql:w=>assert.equal(v,w)}}),
    execution:{setNextRequest:()=>assert.fail('unexpected retry')},
  };
  new Function('pm',script)(pm);
  return !failed;
}
const ok={id:'iop7',done:true,response:{'@type':'type.googleapis.com/google.protobuf.Empty',value:{}}};
const a={id:'grp3',type:'SUBJECT_TYPE_GROUP'},b={id:'usr2',type:'SUBJECT_TYPE_USER'};
const target={resources:{resources:[{type:'compute.instance',id:'ins123'}]}};
const row={id:'acb1',roleId:'rol1',scopeType:'iam.account',scopeId:'acc1',status:'ACTIVE',subjects:[a,b],target};
env.set('opId',ok.id);
assert(execute(poll,ok));
for (const wrong of [{subjects:[a]}, {subjects:[a,a]}, {subjects:[a,{...b,type:a.type}]}, {subjects:[a,b,b]},
                     {scopeId:'acc2'}, {roleId:'rol9'}, {status:'REVOKED'}, {target:{allInScope:{}}},
                     {target:{resources:{resources:[{type:'compute.instance',id:'ins124'}]}}},
                     {target:{resources:{resources:[{type:'other',id:'ins123'}]}}}]) {
  env.set('grantReadAttempts','30');
  assert(!execute(lookup,{accessBindings:[{...row,...wrong}]}));
  assert(!env.has('grantListedCandidate'));assert(!env.has('grant'));
}
assert(execute(lookup,{accessBindings:[row]}));assert(!env.has('grant'));
assert(execute(history,{operations:[{...ok,createdAt:'2026-01-01',description:'Create'}]}));
assert.equal(env.get('grant'),'acb1');
const revoked={...row,status:'REVOKED'};
for (const [receipt,result,valid] of [[ok,row,false],[ok,{...revoked,id:'acb9'},false],
      [{...ok,id:'iop9'},revoked,false],[{...ok,metadata:{}},revoked,false],[ok,revoked,true]]) {
  env.set('revOp',ok.id);env.set('revOpCommitted',ok.id);env.set('revoked','acb1');
  assert(execute(clear,{}));assert(!env.has('revoked'));assert(!env.has('revOpCommitted'));
  assert.equal(execute(revoke,receipt),receipt===ok);
  assert.equal(execute(read,result),valid);assert(!env.has('revOpCommitted'));
  assert.equal(env.get('revoked'),valid?'acb1':undefined);
}
"""
    subprocess.run(["node", "-e", driver], input=json.dumps(scripts), text=True, timeout=15, check=True)


def test_delegation_owner_observes_only_a_new_exact_grant():
    import json
    import subprocess

    module = gen.load_cases_module(gen.CASES_DIR / "iam-grant-delegation.py", gen._INJECTED,
                                   before=gen._reset_step_name_counters)
    d = module._create_d1("test", "delegation")
    first, request, receipt, last = module._grant("grant", "service", "grantId", delegation="delegation")
    assert request.auth == receipt.auth == module.DELEGATE
    assert first.auth == last.auth == module.OWNER
    assert first.path == last.path and "/accessBindings?filter=role" in first.path
    scripts = ["\n".join(step.test_script) for step in (d[-1], first, last)]
    driver = r"""
const assert = require('node:assert/strict');
const [select,before,after] = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const env = new Map(Object.entries({
  accountAId:'acc1',gdRolePullerId:'rol1',gdRolePusherId:'rol2',gdRoleAdminId:'rol3',
  gdDelegateSaId:'sva1',gdRegistryProjectId:'prj1',gdRegistryId:'reg1',service:'sva2',opId:'iop1',
}));
function run(script,page) {
  let failed=false;
  const pm={variables:{replaceIn:v=>v.replace(/\{\{(\w+)\}\}/g,(_,key)=>env.get(key))},
    response:{code:200,json:()=>page},environment:{get:k=>env.get(k),set:(k,v)=>env.set(k,v),unset:k=>env.delete(k)},
    test:(_,fn)=>{try {fn();} catch { failed=true; }},expect:v=>({to:{eql:w=>assert.equal(v,w)}})};
  new Function('pm',script)(pm);
  return !failed;
}
const sa='SUBJECT_TYPE_SERVICE_ACCOUNT';
const d={id:'gdl1',status:'ACTIVE',accountId:'acc1',delegate:{type:sa,id:'sva1'},
  roleIds:['rol3','rol2','rol1'],subjectTypes:[sa,'SUBJECT_TYPE_SYSTEM_CLASS'],
  targetTypes:['registry.repositories','registry.registries']};
for(const wrong of [{accountId:'acc2'},{delegate:{type:sa,id:'sva3'}},{status:'REVOKED'},
                    {roleIds:['rol2']},{targetTypes:[]},{subjectTypes:[sa]}]) {
  env.set('delegationCommitted','iop1');
  assert(!run(select,{grantDelegations:[{...d,...wrong}]}));assert(!env.has('delegation'));
}
env.set('delegationCommitted','iop1');assert(run(select,{grantDelegations:[d]}));assert.equal(env.get('delegation'),'gdl1');
const row={id:'acb1',roleId:'rol2',scopeType:'iam.project',scopeId:'prj1',status:'ACTIVE',delegationId:'gdl1',
  subjects:[{id:'sva2',type:sa}],target:{resources:{resources:[{id:'reg1',type:'registry.registries'}]}}};
const present={accessBindings:[row]};
env.set('grant_grantOpId','iop2');env.set('grantIdCommitted','iop2');
assert(!run(before,present));assert(!run(after,present));assert(!env.has('grantId'));
for(const wrong of [{delegationId:'gdl2'},{scopeId:'prj2'},{status:'REVOKED'},{target:{allInScope:{}}},
                    {subjects:[{id:'sva3',type:sa}]},{roleId:'rol3'},{deletionProtection:true}]) {
  env.set('grantIdCommitted','iop2');assert(run(before,{}));
  assert(!run(after,{accessBindings:[{...row,...wrong}]}));assert(!env.has('grantId'));
}
for(const op of ['iop3','iop2']){
  env.set('grantIdCommitted',op);assert(run(before,{}));
  assert.equal(run(after,present),op==='iop2');
  assert.equal(env.get('grantId'),op==='iop2'?'acb1':undefined);
}
"""
    subprocess.run(["node", "-e", driver], input=json.dumps(scripts), text=True, timeout=15, check=True)


def test_self_registration_requires_a_complete_single_key_delta_and_the_original_receipt():
    import subprocess

    module = gen.load_cases_module(gen.CASES_DIR / "kaname-access-keys.py", gen._INJECTED,
                                   before=gen._reset_step_name_counters)
    before = module._key_snapshot("alice", "add", "A")
    poll, after = module._registered_key("alice", "add", "A")
    assert before.auth == poll.auth == after.auth == "aliceToken"
    assert before.path == after.path == "/iam/v1/users/{{aliceUserId}}/accessKeys"
    assert all(step.insecure_tls for step in (before, poll, after))
    user_poll, user_read = gen.confirmed_user_change(poll, op_var="akAOp", user_var="target",
                                                     verb="block", why="proof", state="BLOCKED")
    assert user_read.path == "/iam/v1/users/{{target}}" and user_read.auth == poll.auth
    assert user_read.insecure_tls and any("ownRestBaseUrl" in line for line in user_read.pre_script)
    scripts = ["\n".join(script) for script in (before.pre_script, before.test_script, poll.test_script,
                                                after.test_script, user_poll.test_script[len(poll.test_script):],
                                                user_read.test_script)]
    driver = r"""
const assert = require('node:assert/strict');
const [start,read,confirm,delta,userPoll,userGet] = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const env = new Map(Object.entries({aliceUserId:'usr1',target:'usr2'}));
function run(script,page) {
  let failed=false;
  const pm={info:{requestName:'add'},response:{code:200,json:()=>page},
    environment:{get:k=>env.get(k),set:(k,v)=>env.set(k,v),unset:k=>env.delete(k)},
    test:(_,fn)=>{try {fn();} catch { failed=true; }},expect:v=>({to:{eql:w=>assert.deepEqual(v,w)}})};
  new Function('pm',script)(pm);
  return !failed;
}
const old={id:'ak-'+'1'.repeat(17),userId:'usr1'}, fresh={...old,id:'ak-'+'2'.repeat(17)};
const ok={id:'iop1',done:true,response:{'@type':'type.googleapis.com/google.protobuf.Empty',value:{}}};
const initial={accessKeys:[old]}, current={accessKeys:[fresh,old]};
function add(first,receipt,last,valid=false) {
  for (const name of ['akAKeyId','akAOp','akAOpCommitted','akABefore']) env.set(name,'stale');
  assert(run(start,{}));
  for (const name of ['akAKeyId','akAOp','akAOpCommitted','akABefore']) assert(!env.has(name));
  const before=run(read,first);
  env.set('akAOp','iop1');
  const done=run(confirm,receipt);
  const added=run(delta,last);
  assert.equal(before && done && added,valid);
  assert.equal(env.get('akAKeyId'),valid ? fresh.id : undefined);
}
add(initial,ok,current,true);
add({},ok,{accessKeys:[fresh]},true);
add({...initial,nextPageToken:'p'},ok,current);
for(const receipt of [{...ok,id:'iop2'},{...ok,error:{code:6}},{...ok,metadata:{id:'ak1'}},
                      {...ok,response:{...ok.response,accessKey:fresh}}]) add(initial,receipt,current);
for(const page of [initial,{accessKeys:[fresh]}, {...current,nextPageToken:'p'},
                   {accessKeys:[old,{...fresh,userId:'usr2'}]}, {accessKeys:[old,fresh,fresh]},
                   {accessKeys:[old,fresh,{...old,id:'ak-'+'3'.repeat(17)}]}]) add(initial,ok,page);
const person={id:'usr2',inviteStatus:'BLOCKED'}, ns='type.googleapis.com/kaname.cloud.iam.v1.';
const detailed={...ok,metadata:{'@type':ns+'BlockUserMetadata',userId:'usr2'},response:{'@type':ns+'User',...person}};
for (const receipt of [ok,detailed]) {
  assert(run(userPoll,receipt)); assert(run(userGet,person));
  assert(run(userPoll,receipt)); assert(!run(userGet,{...person,id:'usr1'}));
  assert(run(userPoll,receipt)); assert(!run(userGet,{...person,inviteStatus:'ACTIVE'}));
}
assert(!run(userPoll,{...detailed,metadata:{...detailed.metadata,userId:'usr3'}}));
assert(!run(userGet,person));
assert(!run(userPoll,{...ok,id:'iop2'}));
"""
    subprocess.run(["node", "-e", driver], input=json.dumps(scripts), text=True, check=True)


def test_cluster_controls_require_separate_grant_and_disable_reads():
    import subprocess

    module = gen.load_cases_module(gen.CASES_DIR / "kaname-cluster-admins.py", gen._INJECTED,
                                   before=gen._reset_step_name_counters)
    request, poll, check, grant = module._cap12_disable_steps()
    assert request.auth == poll.auth == check.auth == module.HA2
    assert check.method == "GET" and check.path == "/iam/v1/serviceAccounts/{{capSvaOffId}}"
    assert grant.auth == module.M and grant.body["subjectId"] == "{{capSvaOffId}}"
    assert any("cap12DisabledSvaId" in line for line in grant.pre_script)
    assert sum("setNextRequest('cap12-sa-disable')" in line for line in poll.test_script) == 1
    scripts = ["\n".join(script) for script in (
        module._target_grant("saved", capture=True, by="actor"), module._target_grant("saved"),
        poll.test_script, check.test_script)]
    driver = r"""
const assert = require('node:assert/strict');
const [capture,same,poll,check] = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const env = new Map(Object.entries({ceremonyCapTargetUserId:'usr1',actor:'usr2',capSvaOffId:'sva1',
  ceremonyCapAdminAccountId:'acc1',cap12DisableOpId:'iop1'}));
function run(script,page) {
  let failed=false;
  const pm={info:{requestName:'disable'},response:{code:200,json:()=>page},
    environment:{get:k=>env.get(k),set:(k,v)=>env.set(k,v),unset:k=>env.delete(k)},
    test:(_,fn)=>{try {fn();} catch { failed=true; }},expect:v=>({to:{eql:w=>assert.deepEqual(v,w)}})};
  new Function('pm',script)(pm);
  return !failed;
}
const row={subjectType:'USER',subjectId:'usr1',grantedByUserId:'usr2',clusterAdminGrantId:'grant1'};
for(const admins of [[],[row,row],[{...row,subjectId:'usr3'}],[{...row,grantedByUserId:'usr3'}],
                    [{...row,subjectType:'SERVICE_ACCOUNT'}]]) {
  env.set('saved','stale'); assert(!run(capture,{admins})); assert(!env.has('saved'));
}
assert(run(capture,{admins:[row]})); assert(run(same,{admins:[row]}));
assert(!run(same,{admins:[{...row,clusterAdminGrantId:'grant2'}]}));
const ok={id:'iop1',done:true,response:{'@type':'type.googleapis.com/google.protobuf.Empty',value:{}}};
const service={id:'sva1',accountId:'acc1',enabled:false};
const ns='type.googleapis.com/kaname.cloud.iam.v1.';
const detailed={...ok,metadata:{'@type':ns+'DisableServiceAccountMetadata',accountId:'acc1',serviceAccountId:'sva1'},
  response:{'@type':ns+'ServiceAccount',...service}};
for(const receipt of [ok,detailed]) {
  for(const invalid of [{...service,id:'sva2'},{...service,accountId:'acc2'},{...service,enabled:true}]) {
    env.delete('cap12DisabledSvaId');
    assert(run(poll,receipt)); assert(!run(check,invalid)); assert(!env.has('cap12DisabledSvaId'));
  }
  assert(run(poll,receipt)); assert(run(check,service)); assert.equal(env.get('cap12DisabledSvaId'),'sva1');
}
for(const bad of [{...ok,id:'iop2'},{...ok,metadata:{}},{...detailed,response:{...detailed.response,accountId:'acc2'}}]) {
  env.delete('cap12DisabledSvaId');
  assert(!run(poll,bad)); assert(!run(check,service)); assert(!env.has('cap12DisabledSvaId'));
}
"""
    subprocess.run(["node", "-e", driver], input=json.dumps(scripts), text=True, check=True)


def test_public_success_matches_the_pg_rest_fixture_and_forbids_any_payload():
    import subprocess

    fixture = Path(__file__).resolve().parents[3] / "internal/repo/kaname/pg/testdata/operation_success.json"
    receipt = json.loads(fixture.read_text())
    poll = gen.Step(name="poll", method="GET", path="/operations/{{op}}", auth="creator")
    script = "\n".join(gen.confirmed_receipt(poll, "op", "ready").test_script)
    driver = r"""
const assert = require('node:assert/strict');
const [script,receipt] = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
function run(response,expected) {
  let failed=false;
  const env = new Map([['op',receipt.id]]);
  const pm={environment:{get:k=>env.get(k),set:(k,v)=>env.set(k,v)},
    response:{code:200,json:()=>({...receipt,response})},
    test:(_,fn)=>{try {fn();} catch { failed=true; }},
    expect:v=>({to:{eql:w=>assert.deepEqual(v,w)}})};
  new Function('pm',script)(pm);
  assert.equal(!failed,expected);
  assert.equal(env.has('ready'),expected);
}
run(receipt.response,true);
for (const value of [undefined,null,0,'',[],{keyId:'not-public'},{secret:'not-public'}])
  run({...receipt.response,value},false);
run({...receipt.response,keyId:'not-public'},false);
run({...receipt.response,'@type':'type.googleapis.com/other'},false);
"""
    subprocess.run(["node", "-e", driver], input=json.dumps([script, receipt]), text=True, check=True)


def test_self_deletion_and_service_account_update_require_their_own_outcome():
    import subprocess

    def items(file, name):
        module = gen.load_cases_module(gen.CASES_DIR / file, gen._INJECTED,
                                       before=gen._reset_step_name_counters)
        return _items(next(case for case in module.CASES if case.id == name))

    flow = items("iam-user.py", "IAM-USR-DL-FLOW-TENANT-LEAVES")
    after = list(flow)[list(flow).index("kn664L-delete-self") + 1:]
    assert after[1:] == [f"kn664L-{resource}-gone-for-cloud-admin" for resource in
                         ("projects", "accounts", "users")] + ["kn664L-token-refused-after-revocation-window"]
    update = items("iam-service-account.py", "IAM-SVA-UP-CRUD-OK")
    scripts = [_script(flow[after[0]], "test"), _script(update["poll-op"], "test"), update["retry-update"]["name"],
               update["get-confirms-update"]["name"], _script(update["retry-update"], "prerequest")]
    assert update["update"]["request"] == update["retry-update"]["request"]
    driver = r"""
const assert = require('node:assert/strict');
const [remove, update, patch, read, guard] = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const env = new Map([['opId','iop2'], ['kn664LUsrOpId','iop1']]);
function run(script, code, body) {
  let failed = false, next = null;
  const pm = {
    info: {requestName: script === remove ? 'removed' : 'updated'},
    response: {code, json: () => body, text: () => JSON.stringify(body)},
    environment: {get:k=>env.get(k), set:(k,v)=>env.set(k,v), unset:k=>env.delete(k)},
    execution: {setNextRequest:n=>{next=n;}},
    test: (_,fn)=>{try {fn();} catch {failed=true;}},
    expect: v=>({to:{eql:w=>assert.deepEqual(v,w)}})
  };
  new Function('pm',script)(pm);
  return {failed,next};
}
const ok = {failed:false,next:null}, fail = {failed:true,next:null};
const hidden = {code:5,message:'operation iop1 not found',details:[]};
const revoked = {code:16,message:'credential is not accepted',details:[]};
const response = {'@type':'type.googleapis.com/google.protobuf.Empty',value:{}};
const done = {id:'iop1',done:true,response};
assert.deepEqual(run(remove,404,hidden),ok);
assert.deepEqual(run(remove,401,revoked),ok);
assert.deepEqual(run(remove,200,done),ok);
for (const [status,body] of [[404,{...hidden,code:7}],[404,{...hidden,message:'operation iop2 not found'}],
  [404,{...hidden,details:[{}]}],[404,{...hidden,metadata:{}}],[401,{...revoked,message:'other'}],
  [200,{...done,id:'iop2'}],[200,{...done,error:{code:9}}]])
  assert.deepEqual(run(remove,status,body),fail);
const error = {code:10,message:'conflicting concurrent change, the operation was not applied; submit a new request'};
const refused = {id:'iop2',done:true,error};
const readAfter = failed => ({failed,next:read});
const canRetry = () => {
  let skipped = false;
  const pm = {environment:{get:k=>env.get(k),unset:k=>env.delete(k)},
              execution:{skipRequest:()=>{skipped=true;}},test:()=>{}};
  new Function('pm',guard.slice(guard.indexOf('const retired =')))(pm);
  return !skipped;
};
assert(!canRetry());
for (const body of [{...refused,id:'iop1'},{...refused,response},{...refused,error:{...error,code:9}},
                    {...refused,error:{...error,message:'unknown'}},{...done,id:'iop2',metadata:{}}])
  assert.deepEqual(run(update,200,body),readAfter(true));
assert.deepEqual(run(update,200,refused),{failed:false,next:patch});
assert(canRetry());
assert(!canRetry());
env.set('opId','iop3');
assert.deepEqual(run(update,200,{...refused,id:'iop3'}),readAfter(true));
assert(!canRetry());
assert.deepEqual(run(update,200,{...done,id:'iop3'}),readAfter(false));
"""
    subprocess.run(["node", "-e", driver], input=json.dumps(scripts), text=True, check=True)
