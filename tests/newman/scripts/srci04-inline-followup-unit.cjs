// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const {srci04FollowupPolicy: policy} = require('./run-rid-native.cjs');
const readsCase = 'IAM-ROL-GET-SRCI04-OLD-ID-REFUSED';
const controlsCase = 'IAM-ROL-AB-SRCI08-SUPERUSER-NEW-ID';
const origin = 'https://localhost:9098';
const basename = 'iam-role-srci04-followup.postman_collection.json';
const sha = '059621018867ed4494e38d17927c74126cf90b2083e15953f885f46b839909e1';
const seed = {systemAdminRolePrevId: 'old-fixture-admin', systemViewerRolePrevId: 'old-fixture-viewer'};
const operation = 'iop0123456789abcdefg';
const deletion = 'iop0123456789abcdefh';
const binding = 'acb0123456789abcdefg';
const reads = [
  ['srci04-get-old-admin', 'GET', '/iam/v1/roles/' + seed.systemAdminRolePrevId, 404, 4],
  ['srci04-get-old-viewer', 'GET', '/iam/v1/roles/' + seed.systemViewerRolePrevId, 400, 4],
];
const controls = [
  ['srci08-list', 'GET', '/iam/v1/roles?pageSize=1000', 200, 5],
  ['srci08b-viewer-refused', 'POST', '/iam/v1/accessBindings', 400, 4],
  ['srci08-admin-granted', 'POST', '/iam/v1/accessBindings', 200, 1, {id: operation, metadata: {accessBindingId: binding}}],
  ['assert-op-success', 'GET', '/operations/' + operation, 200, 2, {id: operation, done: true, response: {}}],
  ['srci08-get-binding', 'GET', '/iam/v1/accessBindings/' + binding, 200, 3],
  ['srci08-cleanup', 'DELETE', '/iam/v1/accessBindings/' + binding, 200, 1, {id: deletion}],
  ['assert-op-success #2', 'GET', '/operations/' + deletion, 200, 2, {id: deletion, done: true, response: {}}],
];

function sourceFixture(caseId) {
  function folder(id, rows, replacements) {
    return {name: id + ' — fixture', item: rows.map(([leaf, method, raw], index) => ({
      name: id + ' :: ' + leaf,
      request: {method, url: {raw: '{{baseUrl}}' + (replacements[index] ?? raw)}},
    }))};
  }
  return {
    caseId, basename, collectionSHA256: sha, publicOrigin: origin,
    collection: {variable: [], item: [
      folder(readsCase, reads, {
        0: '/iam/v1/roles/{{systemAdminRolePrevId}}', 1: '/iam/v1/roles/{{systemViewerRolePrevId}}',
      }),
      folder(controlsCase, controls, {
        3: '/operations/{{srci08OpId}}', 4: '/iam/v1/accessBindings/{{srci08AcbId}}',
        5: '/iam/v1/accessBindings/{{srci08AcbId}}', 6: '/operations/{{srci08DelOpId}}',
      }),
    ]},
  };
}

function apply(gate, caseId, row, sourceLeafIndex) {
  const [leaf, method, path, status, checks, body] = row;
  const name = caseId + ' :: ' + leaf;
  assert.equal(gate.admit(name, method, origin + path), true);
  assert.equal(gate.observe(null, name, {code: status, json: () => body}), true);
  return {
    item: {name}, sourceLeafIndex, request: {method}, response: {code: status},
    actualExpectedOrigin: true,
    assertions: Array.from({length: checks}, (_, i) => ({assertion: 'assertion-' + i, skipped: false})),
  };
}

function countsFixture(unique, executions) {
  return {
    declaredRequests: unique, uniqueRequests: unique, requests: executions.length,
    assertions: executions.reduce((total, row) => total + row.assertions.length, 0),
    unanswered: 0, failed: 0, skipped: 0, failureCount: 0, wrongOrigin: 0,
    unexpectedItems: 0, emptyAssertionRequests: 0, missing: [],
  };
}

test('SRCI04 followup admits exactly the two reviewed selectors and source shapes', () => {
  for (const id of [readsCase, controlsCase]) {
    assert.equal(policy.selects(id, basename), true);
    assert.equal(policy.selects(id, 'iam-role-srci04-refusal.postman_collection.json'), false);
    assert.equal(policy.matchesSource(sourceFixture(id)), true);
  }
  assert.equal(policy.selects('registry-installation-rid08-EXAMPLE', basename), false);
  for (const mutate of [
    x => { x.collectionSHA256 = 'f'.repeat(64); },
    x => { x.publicOrigin += '/'; },
    x => { x.collection.item[0].item.reverse(); },
    x => { x.collection.item[1].item.pop(); },
    x => { x.collection.item[1].item[0].request.url.raw += '&anything=true'; },
    x => { x.collection.item[1].item[5].request.method = 'POST'; },
  ]) {
    const changed = sourceFixture(controlsCase);
    mutate(changed);
    assert.equal(policy.matchesSource(changed), false);
  }
});

test('SRCI04 followup admits and attests the precise old-id reads only', () => {
  const gate = policy.createGate(readsCase, seed);
  const receipts = reads.map((row, i) => apply(gate, readsCase, row, i));
  assert.equal(gate.acceptsResult(countsFixture(2, receipts), receipts), true);
  for (const [index, [leaf, method, path]] of reads.entries()) {
    assert.equal(gate.matchesExecution(index, readsCase + ' :: ' + leaf, method, origin + path), true);
    assert.equal(gate.matchesExecution(index, readsCase + ' :: ' + leaf, method, origin + path + '?extra'), false);
  }
  assert.equal(gate.admit(receipts[1].item.name, 'GET', origin + reads[1][2]), false);
  assert.equal(gate.acceptsResult(countsFixture(2, receipts), receipts), false);
});

test('SRCI08 accepts exact acquired IDs, two bounded polls, and per-leaf receipts', () => {
  const gate = policy.createGate(controlsCase, seed);
  const receipts = [];
  for (const [i, row] of controls.entries()) {
    if (i === 3 || i === 6) {
      const pending = row.slice();
      pending[4] = 1;
      pending[5] = {id: row[5].id, done: false};
      receipts.push(apply(gate, controlsCase, pending, i + 2));
    }
    receipts.push(apply(gate, controlsCase, row, i + 2));
  }
  const counts = countsFixture(7, receipts);
  assert.equal(counts.assertions, 20);
  assert.equal(gate.acceptsResult(counts, receipts), true);
  for (const mutate of [
    x => { x[3].sourceLeafIndex--; },
    x => { x[3].response.code = 404; },
    x => { x[3].assertions.push({assertion: 'assertion-1', skipped: false}); },
    x => { x[4].assertions.pop(); },
    x => { x[4].assertions[1].skipped = true; },
    x => { delete x[4].assertions[1]; },
    x => { x[4].actualExpectedOrigin = false; },
    x => { [x[4], x[5]] = [x[5], x[4]]; },
  ]) {
    const changed = structuredClone(receipts);
    mutate(changed);
    assert.equal(gate.acceptsResult(countsFixture(7, changed), changed), false);
  }
});

test('SRCI08 denies altered URLs and leaf order before network', () => {
  for (const altered of [
    controls[0][2] + '&extra=x',
    controls[0][2] + '#fragment',
    '/iam/v1/roles',
  ]) {
    const gate = policy.createGate(controlsCase, seed);
    assert.equal(gate.admit(controlsCase + ' :: ' + controls[0][0], 'GET', origin + altered), false);
  }
  const first = policy.createGate(controlsCase, seed);
  assert.equal(first.admit(controlsCase + ' :: ' + controls[1][0], 'POST', origin + controls[1][2]), false);
  const unbound = policy.createGate(controlsCase, seed);
  for (const i of [0, 1, 2]) apply(unbound, controlsCase, controls[i], i + 2);
  assert.equal(unbound.admit(controlsCase + ' :: ' + controls[3][0], 'GET', origin + '/operations/' + deletion), false);

  const getBinding = policy.createGate(controlsCase, seed);
  for (const i of [0, 1, 2, 3]) apply(getBinding, controlsCase, controls[i], i + 2);
  assert.equal(getBinding.admit(controlsCase + ' :: ' + controls[4][0], 'GET', origin + '/iam/v1/accessBindings/acb0123456789abcdeff'), false);
});

test('SRCI08 rejects unidentified responses, RYW retries, wrong poll identities, and over-cap polling', () => {
  function started(index) {
    const gate = policy.createGate(controlsCase, seed);
    for (let i = 0; i < index; i++) apply(gate, controlsCase, controls[i], i + 2);
    return gate;
  }
  for (const [index, status, body] of [
    [2, 403, {}], [2, 200, {id: false}], [3, 200, {id: deletion, done: false}],
    [3, 200, {id: operation, done: true, error: {}}], [4, 404, {}],
    [5, 403, {}], [5, 200, {id: operation}], [6, 200, {id: operation, done: true, response: {}}],
  ]) {
    const gate = started(index);
    const [leaf, method, path] = controls[index];
    const label = controlsCase + ' :: ' + leaf;
    assert.equal(gate.admit(label, method, origin + path), true);
    assert.equal(gate.observe(null, label, {code: status, json: () => body}), false);
    assert.equal(gate.admit(label, method, origin + path), false);
  }
  for (const index of [3, 6]) {
    const gate = started(index);
    const pending = controls[index].slice();
    pending[4] = 1;
    pending[5] = {id: controls[index][5].id, done: false};
    for (let i = 0; i < 50; i++) apply(gate, controlsCase, pending, index + 2);
    const [leaf, method, path] = controls[index];
    const name = controlsCase + ' :: ' + leaf;
    assert.equal(gate.admit(name, method, origin + path), true);
    assert.equal(gate.observe(null, name, {code: 200, json: () => pending[5]}), false);
    assert.equal(gate.admit(name, method, origin + path), false);
  }
});
