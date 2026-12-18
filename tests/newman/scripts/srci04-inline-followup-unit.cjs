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
const sha = '27de28b0a1506afa72364ef6c32bfb45501f73f29459aa8b4645dca06f94de94';
const seed = {systemAdminRolePrevId: 'old-fixture-admin', systemViewerRolePrevId: 'old-fixture-viewer'};
const reads = [
  ['srci04-get-old-admin', 'GET', '/iam/v1/roles/' + seed.systemAdminRolePrevId, 404, 4],
  ['srci04-get-old-viewer', 'GET', '/iam/v1/roles/' + seed.systemViewerRolePrevId, 400, 4],
];
const controls = [
  ['srci08-list', 'GET', '/iam/v1/roles?pageSize=1000', 200, 5],
  ['srci08b-viewer-refused', 'POST', '/iam/v1/accessBindings', 400, 4, {code: 3}],
  ['srci08-admin-refused', 'POST', '/iam/v1/accessBindings', 400, 4, {code: 3}],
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
      folder(controlsCase, controls, {}),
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
    x => { x.collection.item[1].item[2].request.method = 'GET'; },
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

test('SRCI08 requires both refusals and exact per-leaf receipts', () => {
  const gate = policy.createGate(controlsCase, seed);
  const receipts = controls.map((row, i) => apply(gate, controlsCase, row, i + 2));
  const counts = countsFixture(3, receipts);
  assert.equal(counts.assertions, 13);
  assert.equal(gate.acceptsResult(counts, receipts), true);
  for (const mutate of [
    x => { x[2].sourceLeafIndex--; },
    x => { x[2].response.code = 200; },
    x => { x[1].assertions.push({assertion: 'assertion-1', skipped: false}); },
    x => { x[2].assertions.pop(); },
    x => { x[2].assertions[1].skipped = true; },
    x => { delete x[2].assertions[1]; },
    x => { x[2].actualExpectedOrigin = false; },
    x => { [x[1], x[2]] = [x[2], x[1]]; },
    x => { x.pop(); },
    x => { x.push(x[2]); },
  ]) {
    const changed = structuredClone(receipts);
    mutate(changed);
    assert.equal(gate.acceptsResult(countsFixture(3, changed), changed), false);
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
  const finished = policy.createGate(controlsCase, seed);
  for (const i of [0, 1, 2]) apply(finished, controlsCase, controls[i], i + 2);
  assert.equal(finished.admit(controlsCase + ' :: ' + controls[2][0], 'POST', origin + controls[2][2]), false);
});

test('SRCI08 denies unexpected success, authorization errors and Operation-shaped refusals', () => {
  for (const index of [1, 2]) {
    for (const [status, body] of [
      [403, {code: 7}], [200, {id: 'unexpected'}], [400, {code: 7}], [400, {}],
      [400, {code: 3, id: 'unexpected'}], [400, {code: 3, done: false}], [400, {code: 3, metadata: {}}],
    ]) {
      const gate = policy.createGate(controlsCase, seed);
      for (let i = 0; i < index; i++) apply(gate, controlsCase, controls[i], i + 2);
      const [leaf, method, path] = controls[index];
      const label = controlsCase + ' :: ' + leaf;
      assert.equal(gate.admit(label, method, origin + path), true);
      assert.equal(gate.observe(null, label, {code: status, json: () => body}), false);
      assert.equal(gate.admit(label, method, origin + path), false);
    }
  }
});
