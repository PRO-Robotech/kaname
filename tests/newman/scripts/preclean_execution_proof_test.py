# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pre-clean доказательство различает исходную identity и потерянную при чистке."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import uuid

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
HELPER_PATH = ROOT / '.github/scripts/preclean-execution-proof.py'
spec = importlib.util.spec_from_file_location('preclean_execution_proof', HELPER_PATH)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
CANARY = 'fixture-only-sensitive-value-never-public-7Q2x'
LANE = 'identity'


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))


def read_json(path):
    return json.loads(path.read_text())


@pytest.fixture
def world(tmp_path, monkeypatch):
    root = tmp_path / 'repo'; root.mkdir()
    private = tmp_path / 'private'
    for name in (helper.SELF, helper.VERIFIER, helper.WORKFLOW):
        target = root / name; target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
    lanes = helper.declared_lanes(root)
    lane_of = {stem: lane for lane, stems in lanes.items() for stem in stems}
    # Контрпример158/167: запросы и scripts одинаковы, различаются только исходные имена.
    names = ['IAM-GDU-EXPAND-ROLE-ALLOWED-PATCH-S-B0-effective',
             'IAM-GDU-EXPAND-ROLE-ALLOWED-B0-still-allowed']
    leaves = [{'name': name, 'request': {'method': 'GET', 'url': 'https://fixture.invalid/'}} for name in names]
    for stem in helper.STEMS:
        original = tmp_path / 'original' / lane_of[stem]
        cleaned = tmp_path / 'cleaned' / f'{helper.REPORT}-{lane_of[stem]}'
        collection = {'info': {'name': stem}, 'item': [{'name': 'fixture-folder', 'item': copy.deepcopy(leaves)}]}
        write_json(root / f'tests/newman/collections/{stem}.postman_collection.json', collection)
        embedded = copy.deepcopy(collection)
        for i, leaf in enumerate(embedded['item'][0]['item']):
            leaf['id'] = str(uuid.uuid5(uuid.NAMESPACE_URL, f'https://fixture.invalid/{stem}/{i}'))
        executions = [{'cursor': {'position': i, 'length': 2}, 'item': copy.deepcopy(leaf),
                       'response': {'code': 200}, 'assertions': [{'assertion': 'fixture check', 'skipped': False}]}
                      for i, leaf in enumerate(embedded['item'][0]['item'])]
        report = {'collection': embedded,
                  'environment': {'values': [{'key': 'jwtFixture', 'value': CANARY}]},
                  'run': {'executions': executions, 'failures': [],
                          'stats': {'iterations': {'total': 1, 'pending': 0, 'failed': 0},
                                    'items': {'total': 2, 'pending': 0, 'failed': 0},
                                    'scripts': {'total': 8, 'pending': 0, 'failed': 0},
                                    'prerequestScripts': {'total': 4, 'pending': 0, 'failed': 0},
                                    'testScripts': {'total': 4, 'pending': 0, 'failed': 0},
                                    'requests': {'total': 2, 'pending': 0, 'failed': 0},
                                    'assertions': {'total': 2, 'pending': 0, 'failed': 0}}}}
        write_json(original / (stem + '.json'), report)
        (original / (stem + '.rc')).write_text('0\n')
        public = copy.deepcopy(report)
        public['environment']['values'][0]['value'] = 'REDACTED'
        for leaf in public['collection']['item'][0]['item']:
            leaf['name'] = 'REDACTED-IDENTITY'
        for execution in public['run']['executions']:
            execution['item']['name'] = 'REDACTED-IDENTITY'
        write_json(cleaned / (stem + '.json'), public)
        (cleaned / (stem + '.cli')).write_text('REDACTED CLI\n')
        (cleaned / (stem + '.rc')).write_text('0\n')
    git_env = os.environ.copy()
    git_env.update(GIT_AUTHOR_NAME='fixture', GIT_AUTHOR_EMAIL='fixture@example.invalid',
                   GIT_COMMITTER_NAME='fixture', GIT_COMMITTER_EMAIL='fixture@example.invalid')
    def git(*argv):
        return subprocess.check_output(['git', '-C', str(root), *argv], env=git_env, stderr=subprocess.PIPE, text=True).strip()
    git('init', '-q', '-b', 'main')
    git('add', '.'); git('commit', '-qm', 'fixture common ancestor')
    git('checkout', '-qb', 'feature')
    (root / 'head-only.txt').write_text('head')
    git('add', '.'); git('commit', '-qm', 'fixture PR head')
    head = git('rev-parse', 'HEAD')
    git('checkout', '-q', 'main')
    (root / 'base-only.txt').write_text('base')
    git('add', '.'); git('commit', '-qm', 'fixture base advance')
    base = git('rev-parse', 'HEAD')
    git('merge', '--no-ff', '-m', 'fixture synthetic merge', 'feature')
    checkout = git('rev-parse', 'HEAD')
    assert len({base, head, checkout}) == 3
    assert git('rev-list', '--parents', '-n', '1', 'HEAD').split() == [checkout, base, head]
    event_path = tmp_path / 'event.json'
    write_json(event_path, {'number': 1119, 'pull_request': {'head': {'sha': head}, 'base': {'sha': base}}})
    for key, value in {'GITHUB_EVENT_PATH': str(event_path), 'GITHUB_REPOSITORY': 'PRO-Robotech/kaname',
                       'GITHUB_SHA': checkout, 'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '2',
                       'GITHUB_JOB': helper.SHARD_JOB}.items():
        monkeypatch.setenv(key, value)
    return root, tmp_path / 'original' / LANE, private, tmp_path / 'cleaned' / f'{helper.REPORT}-{LANE}'


def test_original_names_proved_before_lossy_cleaning(world):
    root, original, private, cleaned = world
    stems = helper.declared_lanes(root)[LANE]
    assert helper.prove(root, original, private, LANE)
    state = read_json(private / 'state.json')
    assert state['verifierActualRC'] == 0 and state['census']['judged'] == len(stems)
    receipt = helper.seal(root, original, private, cleaned, LANE)
    helper.validate_receipt(receipt, cleaned, LANE, stems)
    assert receipt['census']['declared'] == receipt['census']['executed'] == 2 * len(stems)
    assert all(row['sourceFingerprint'] == row['reportFingerprint'] for row in receipt['collections'])
    assert CANARY not in json.dumps(receipt)


def test_manual_dispatch_without_origin_main_uses_shared_base(world, monkeypatch):
    root, original, private, cleaned = world
    pr = helper.provenance(root)
    write_json(Path(os.environ['GITHUB_EVENT_PATH']), {'ref': 'diagnostic'})
    monkeypatch.setenv('GITHUB_EVENT_NAME', 'workflow_dispatch')
    monkeypatch.setenv('KANAME_CEREMONY_MANUAL_BASE_SHA', pr['baseSHA'])
    assert helper.git(root, 'for-each-ref', 'refs/remotes/origin/main') == ''
    assert helper.prove(root, original, private, LANE)
    receipt = helper.seal(root, original, private, cleaned, LANE)
    observed = receipt['provenance']
    assert observed['baseSHA'] == pr['baseSHA']
    assert observed['headSHA'] == pr['checkoutSHA']
    assert observed['checkoutKind'] == 'head' and observed['PR'] == 0
    monkeypatch.setenv('GITHUB_JOB', helper.AGGREGATE_JOB)
    assert helper.provenance(root, helper.AGGREGATE_JOB)['baseSHA'] == observed['baseSHA']
    monkeypatch.delenv('KANAME_CEREMONY_MANUAL_BASE_SHA')
    with pytest.raises(ValueError):
        helper.provenance(root, helper.AGGREGATE_JOB)


def test_alias_swap_same_request_and_scripts_is_unjudged(world):
    root, original, private, cleaned = world
    path = original / (helper.STEMS[0] + '.json'); doc = read_json(path)
    first, second = doc['collection']['item'][0]['item']
    assert first['request'] == second['request'] and first.get('event') == second.get('event')
    first['name'], second['name'] = second['name'], first['name']
    write_json(path, doc)
    assert not helper.prove(root, original, private, LANE)
    assert read_json(private / 'state.json')['verifierActualRC'] == 3
    with pytest.raises(ValueError):
        helper.seal(root, original, private, cleaned, LANE)
    assert not (cleaned / 'preclean-execution-proof.json').exists()


@pytest.mark.parametrize('kind', ['missing-report', 'missing-source', 'wrong-stem', 'wrong-cursor'])
def test_missing_wrong_or_unjudged_input_is_rejected(world, kind):
    root, original, private, cleaned = world
    if kind == 'missing-report':
        (original / (helper.STEMS[0] + '.json')).unlink()
    elif kind == 'missing-source':
        (root / f'tests/newman/collections/{helper.STEMS[0]}.postman_collection.json').unlink()
    elif kind == 'wrong-stem':
        path = root / helper.WORKFLOW
        path.write_text(path.read_text().replace('--service authz-deny', '--service wrong-stem'))
    else:
        path = original / (helper.STEMS[0] + '.json'); doc = read_json(path)
        doc['run']['executions'][0]['cursor']['length'] = 999
        write_json(path, doc)
    assert not helper.prove(root, original, private, LANE)
    with pytest.raises(ValueError):
        helper.seal(root, original, private, cleaned, LANE)


@pytest.mark.parametrize('kind', ['failed', 'skipped', 'nonzero-newman'])
def test_numeric_green_cannot_hide_failed_or_skipped_assertions(world, kind):
    root, original, private, cleaned = world
    stem = helper.STEMS[0]; path = original / (stem + '.json'); doc = read_json(path)
    if kind == 'failed':
        doc['run']['stats']['assertions']['failed'] = 1
    elif kind == 'skipped':
        doc['run']['executions'][0]['assertions'][0]['skipped'] = True
    else:
        (original / (stem + '.rc')).write_text('1\n')
    write_json(path, doc)
    assert not helper.prove(root, original, private, LANE)


@pytest.mark.parametrize('kind', ['source', 'verifier', 'original', 'stdout'])
def test_preclean_bytes_must_remain_stable_until_seal(world, kind):
    root, original, private, cleaned = world
    assert helper.prove(root, original, private, LANE)
    path = {'source': root / f'tests/newman/collections/{helper.STEMS[0]}.postman_collection.json',
            'verifier': root / helper.VERIFIER, 'original': original / (helper.STEMS[0] + '.json'),
            'stdout': private / 'verifier.stdout'}[kind]
    path.write_bytes(path.read_bytes() + b'\n')
    with pytest.raises(ValueError):
        helper.seal(root, original, private, cleaned, LANE)
    assert not (cleaned / 'preclean-execution-proof.json').exists()


def test_postclean_hash_binding_detects_later_mutation(world):
    root, original, private, cleaned = world
    assert helper.prove(root, original, private, LANE)
    receipt = helper.seal(root, original, private, cleaned, LANE)
    path = cleaned / (helper.STEMS[0] + '.json'); path.write_bytes(path.read_bytes() + b'\n')
    with pytest.raises(ValueError):
        helper.validate_receipt(receipt, cleaned, LANE, helper.declared_lanes(root)[LANE])


def test_public_schema_has_no_free_text_or_secret_slots(world):
    root, original, private, cleaned = world
    assert helper.prove(root, original, private, LANE)
    receipt = helper.seal(root, original, private, cleaned, LANE)
    mutations = []
    bad = copy.deepcopy(receipt); bad['token'] = CANARY; mutations.append(bad)
    bad = copy.deepcopy(receipt); bad['collections'][0]['request'] = CANARY; mutations.append(bad)
    bad = copy.deepcopy(receipt); bad['provenance']['jobKey'] = CANARY; mutations.append(bad)
    bad = copy.deepcopy(receipt); bad['verifierStdoutSHA256'] = CANARY; mutations.append(bad)
    bad = copy.deepcopy(receipt); bad['census']['judged'] = True; mutations.append(bad)
    for bad in mutations:
        with pytest.raises(ValueError):
            helper.validate_receipt(bad, cleaned, LANE, helper.declared_lanes(root)[LANE])


def test_registry_and_delegation_fixtures_are_isolated_from_subjects():
    workflow = yaml.safe_load((ROOT / helper.WORKFLOW).read_text())
    steps = workflow['jobs'][helper.SHARD_JOB]['steps']
    registry_and_delegation = (
        'stand-own.sh registration-writer-plan',
        'seed_registry_resource.py --prepare-full-stand',
        'seed_registry_resource.py || rc=$?',
        'seed_delegation.py || rc=$?',
    )
    for command in registry_and_delegation:
        matches = [step for step in steps if command in step.get('run', '')]
        assert len(matches) == 1, command
        assert matches[0].get('if') == "${{ matrix.lane != 'subjects' }}", command


def test_current_workflow_proves_then_redacts_then_seals():
    workflow = yaml.safe_load((ROOT / helper.WORKFLOW).read_text())
    producer = workflow['jobs'][helper.SHARD_JOB]
    steps = producer['steps']
    proof = [i for i, step in enumerate(steps) if 'preclean-execution-proof.py prove' in step.get('run', '')]
    clean = [i for i, step in enumerate(steps) if 'preclean-execution-proof.py seal' in step.get('run', '')]
    assert len(proof) == len(clean) == 1 and proof[0] < clean[0]
    run = steps[clean[0]]['run']
    assert run.index('redact-newman-report.py --in') < run.index('preclean-execution-proof.py seal')
    assert steps[proof[0]]['if'] == 'always()'
    lanes = helper.declared_lanes(ROOT)
    assert sorted(stem for stems in lanes.values() for stem in stems) == sorted(helper.STEMS)
    assert producer['timeout-minutes'] == 40
    assert [step['timeout-minutes'] for step in steps if step.get('name', '').startswith(helper.STEP)] == [15] * len(lanes)
    public = [step['with'] for step in steps if step.get('uses', '').startswith('actions/upload-artifact@')]
    assert {'name': helper.REPORT + '-${{ matrix.lane }}', 'path': 'tests/newman/out-public',
            'if-no-files-found': 'error', 'overwrite': True} in public
    aggregate = workflow['jobs'][helper.AGGREGATE_JOB]
    assert helper.SHARD_JOB in aggregate['needs']
    aggregate_step = next(step for step in aggregate['steps'] if 'preclean-execution-proof.py aggregate' in step.get('run', ''))
    assert aggregate_step['env']['CEREMONY_SHARDS_RESULT'] == '${{ needs.stand-ceremony-shards.result }}'
    manual = workflow['jobs']['changes']
    assert manual['outputs']['manual_main_sha'] == '${{ steps.manual-base.outputs.sha }}'
    assert next(step['if'] for step in manual['steps'] if step.get('id') == 'manual-base') == "github.event_name == 'workflow_dispatch'"
    for env in (producer['env'], aggregate_step['env']):
        assert env['KANAME_CEREMONY_MANUAL_BASE_SHA'] == '${{ needs.changes.outputs.manual_main_sha }}'
    assert aggregate_step['run'].startswith('test "$CEREMONY_SHARDS_RESULT" = success\n')
    assert '"$proof_python" -m pip install --quiet pyyaml==6.0.3' in aggregate_step['run']
    for role in (producer, aggregate):
        checkouts = [step for step in role['steps'] if step.get('uses', '').startswith('actions/checkout@')]
        assert len(checkouts) == 1 and checkouts[0]['with']['fetch-depth'] == 2


@pytest.mark.parametrize('kind', ['missing-artifact', 'wrong-lane', 'duplicate-stem', 'wrong-run',
                                  'future-attempt', 'wrong-source', 'changed-cli', 'changed-rc',
                                  'changed-json', 'complete', 'complete-rerun'])
def test_aggregate_requires_every_matching_redacted_lane(world, tmp_path, monkeypatch, kind):
    root, original, private, cleaned = world
    lanes = helper.declared_lanes(root)
    for lane in lanes:
        reused = kind == 'complete-rerun' and lane == LANE
        monkeypatch.setenv('GITHUB_RUN_ATTEMPT', '1' if reused else '2')
        raw_lane = original.parent / lane
        cleaned_lane = cleaned.parent / f'{helper.REPORT}-{lane}'
        state = private.with_name(f'private-{lane}')
        assert helper.prove(root, raw_lane, state, lane)
        helper.seal(root, raw_lane, state, cleaned_lane, lane)
    monkeypatch.setenv('GITHUB_RUN_ATTEMPT', '2')

    complete = kind in ('complete', 'complete-rerun')
    if kind == 'missing-artifact':
        cleaned.rename(tmp_path / 'lost-artifact')
    elif kind.startswith('changed-'):
        suffix = kind.removeprefix('changed-')
        (cleaned / (helper.STEMS[0] + '.' + suffix)).write_text('changed')
    elif not complete:
        path = cleaned / helper.RECEIPT
        receipt = read_json(path)
        if kind == 'wrong-lane':
            receipt['lane'] = 'subjects'
        elif kind == 'duplicate-stem':
            receipt['collections'][1] = receipt['collections'][0]
        elif kind == 'wrong-run':
            receipt['provenance']['runID'] += 1
        elif kind == 'future-attempt':
            receipt['provenance']['runAttempt'] += 1
        else:
            receipt['collections'][0]['sourceSHA256'] = '0' * 64
        write_json(path, receipt)

    monkeypatch.setenv('GITHUB_JOB', helper.AGGREGATE_JOB)
    output = tmp_path / 'aggregate'
    if not complete:
        with pytest.raises(ValueError):
            helper.aggregate(root, cleaned.parent, output)
        assert not output.exists()
        return

    receipt = helper.aggregate(root, cleaned.parent, output)
    assert receipt == read_json(output / helper.RECEIPT)
    assert receipt['census']['judged'] == receipt['census']['matched'] == 19
    assert receipt['census']['declared'] == receipt['census']['executed'] == 38
    assert [row['stem'] for row in receipt['collections']] == list(helper.STEMS)
    assert [record['lane'] for record in receipt['shards']] == list(lanes)
    for record in receipt['shards']:
        path = output / 'shard-proof' / (record['lane'] + '.json')
        assert record['receiptSHA256'] == helper.file_sha(path)
        expected_attempt = 1 if kind == 'complete-rerun' and record['lane'] == LANE else 2
        assert read_json(path)['provenance']['runAttempt'] == expected_attempt
    for stem in helper.STEMS:
        assert (output / (stem + '.rc')).read_text() == '0\n'
        assert (output / (stem + '.cli')).read_text() == 'REDACTED CLI\n'
        assert CANARY not in (output / (stem + '.json')).read_text()


def test_real_shallow_merge_depth1_refused_depth2_proved(world, tmp_path):
    root, original, private, cleaned = world
    event = read_json(Path(os.environ['GITHUB_EVENT_PATH']))
    head = event['pull_request']['head']['sha']; base = event['pull_request']['base']['sha']
    checkout = os.environ['GITHUB_SHA']
    clones = {}
    for depth in (1, 2):
        clone = tmp_path / f'checkout-depth{depth}'
        # file:// включает настоящий shallow transport; обычный local path проигнорировал бы depth.
        subprocess.run(['git', 'clone', '-q', '--depth', str(depth), '--branch', 'main', root.as_uri(), str(clone)],
                       check=True, capture_output=True)
        assert (clone / '.git/shallow').is_file()
        clones[depth] = clone
    parents1 = subprocess.check_output(['git', '-C', str(clones[1]), 'rev-list', '--parents', '-n', '1', 'HEAD'], text=True).split()
    assert parents1 == [checkout]
    rejected = tmp_path / 'private-depth1'
    assert not helper.prove(clones[1], original, rejected, LANE)
    assert read_json(rejected / 'state.json')['accepted'] is False
    parents2 = subprocess.check_output(['git', '-C', str(clones[2]), 'rev-list', '--parents', '-n', '1', 'HEAD'], text=True).split()
    assert parents2 == [checkout, base, head]
    subprocess.run(['git', '-C', str(clones[2]), 'cat-file', '-e', head + '^{commit}'], check=True, capture_output=True)
    accepted = tmp_path / 'private-depth2'
    assert helper.prove(clones[2], original, accepted, LANE)
    receipt = helper.seal(clones[2], original, accepted, cleaned, LANE)
    assert receipt['provenance']['checkoutKind'] == 'pr-merge'
    assert receipt['provenance']['checkoutParents'] == [base, head]
    assert receipt['provenance']['headSHA'] == head and receipt['provenance']['checkoutSHA'] == checkout


@pytest.mark.parametrize('kind', ['run-error', 'pending', 'stats-bool', 'stats-float',
                                  'wrong-item-id', 'wrong-item-name', 'duplicate-sdk-id',
                                  'empty-assertion', 'malformed-assertion', 'blank-assertion',
                                  'malformed-skipped', 'malformed-error'])
def test_terminal_integrity_rejects_even_if_canonical_coverage_is_zero(world, kind):
    root, original, private, cleaned = world
    path = original / (helper.STEMS[0] + '.json'); doc = read_json(path)
    run = doc['run']; execution = run['executions'][0]
    if kind == 'run-error':
        run['error'] = {'name': 'FixtureError', 'message': CANARY}
    elif kind == 'pending':
        run['stats']['testScripts']['pending'] = 1
    elif kind == 'stats-bool':
        run['stats']['scripts']['total'] = True
    elif kind == 'stats-float':
        run['stats']['items']['total'] = 2.0
    elif kind == 'wrong-item-id':
        execution['item']['id'] = str(uuid.uuid4())
    elif kind == 'wrong-item-name':
        execution['item']['name'] += '-wrong'
    elif kind == 'duplicate-sdk-id':
        leaves = doc['collection']['item'][0]['item']
        leaves[1]['id'] = leaves[0]['id']
    elif kind == 'empty-assertion':
        execution['assertions'][0] = {}
    elif kind == 'malformed-assertion':
        execution['assertions'][0] = {'assertion': 7, 'skipped': False}
    elif kind == 'blank-assertion':
        execution['assertions'][0]['assertion'] = '  '
    elif kind == 'malformed-skipped':
        execution['assertions'][0]['skipped'] = 0
    else:
        execution['assertions'][0]['error'] = False
    write_json(path, doc)
    assert not helper.prove(root, original, private, LANE)
    state = read_json(private / 'state.json')
    assert state['verifierActualRC'] == 0
    assert state['accepted'] is False
    with pytest.raises(ValueError):
        helper.seal(root, original, private, cleaned, LANE)
    assert not (cleaned / 'preclean-execution-proof.json').exists()


def test_repeated_poll_position_is_legal_without_script_total_equality(world):
    root, original, private, cleaned = world
    path = original / (helper.STEMS[0] + '.json'); doc = read_json(path)
    run = doc['run']
    run['executions'].append(copy.deepcopy(run['executions'][0]))
    run['stats']['requests']['total'] = run['stats']['assertions']['total'] = 3
    run['stats']['items']['total'] = 3
    run['stats']['scripts']['total'] = 12
    run['stats']['prerequestScripts']['total'] = run['stats']['testScripts']['total'] = 6
    write_json(path, doc)
    # Чистка в этой синтетической оси не исполняется; очищенные bytes связываются как данные.
    assert helper.prove(root, original, private, LANE)
    receipt = helper.seal(root, original, private, cleaned, LANE)
    row = receipt['collections'][0]
    assert row['requests'] == row['assertions'] == 3 and row['leaves'] == row['executed'] == 2
