// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const {
  refusalSource, matchesRefusalSource, matchesRefusalRequest, createRefusalGate,
} = require('./run-rid-native.cjs').srci04RefusalPolicy;

const itemName = 'IAM-ROL-GET-SRCI04-OLD-ID-REFUSED :: srci04-grant-old-admin';
const requestURL = 'https://localhost:9098/iam/v1/accessBindings';

function sourceFixture() {
  const request = {
    method: 'POST',
    url: {raw: '{{baseUrl}}/iam/v1/accessBindings'},
    body: {mode: 'raw', raw: '{"subjectType": "user", "subjectId": "{{userNOBId}}", ' +
      '"roleId": "{{systemAdminRolePrevId}}", "scopeType": "iam.cluster", ' +
      '"scopeId": "cluster_root", "target": {"allInScope": {}}}'},
  };
  return {
    caseId: 'IAM-ROL-GET-SRCI04-OLD-ID-REFUSED',
    basename: 'iam-role-srci04-refusal.postman_collection.json',
    collectionSHA256: '5412d1d808c241e786e42c2b9c2be46c88ec8a28c06dc736670d563efdec15fa',
    publicOrigin: 'https://localhost:9098',
    collection: {variable: [], item: [{name: 'IAM-ROL-GET-SRCI04-OLD-ID-REFUSED — fixture',
      item: [{name: itemName, request}]}]},
  };
}

function resultFixture() {
  const counts = {
    declaredRequests: 1, uniqueRequests: 1, requests: 1, assertions: 5,
    unanswered: 0, failed: 0, skipped: 0, failureCount: 0, wrongOrigin: 0,
    unexpectedItems: 0, emptyAssertionRequests: 0, missing: [],
  };
  const execution = {
    item: {name: itemName}, sourceLeafIndex: 0,
    request: {method: 'POST'}, actualExpectedOrigin: true, response: {code: 403},
    assertions: Array.from({length: 5}, (_, index) => ({assertion: 'assertion-' + index, skipped: false})),
  };
  return {counts, executions: [execution]};
}

test('SRCI04 source matches only the fixed collection', () => {
  const fixture = sourceFixture();
  const {collection, ...expected} = fixture;
  assert.deepEqual(refusalSource, expected);
  assert.equal(matchesRefusalSource(fixture), true);
  for (const change of [
    (x) => { x.caseId += '-OTHER'; },
    (x) => { x.basename = 'iam-role-srci04-full.postman_collection.json'; },
    (x) => { x.collectionSHA256 = 'f'.repeat(64); },
    (x) => { x.publicOrigin = 'https://localhost:9198'; },
    (x) => { x.collection.item[0].name = 'fixture'; },
    (x) => { x.collection.item.push(x.collection.item[0]); },
    (x) => { x.collection.item[0].item.push(x.collection.item[0].item[0]); },
    (x) => { x.collection.item[0].item[0].name = 'srci04-grant-old-admin'; },
    (x) => { x.collection.item[0].item[0].request.url.raw += '?extra'; },
    (x) => { x.collection.item[0].item[0].request.method = 'GET'; },
    (x) => { x.collection.item[0].item[0].request.body.raw = '{}'; },
  ]) {
    const changed = sourceFixture();
    change(changed);
    assert.equal(matchesRefusalSource(changed), false);
  }
  assert.equal(collection.item.length, 1);
});

test('SRCI04 admission requires that leaf, method, and entire URL exactly', () => {
  assert.equal(matchesRefusalRequest(itemName, 'POST', requestURL), true);
  for (const request of [
    ['srci04-grant-old-admin', 'POST', requestURL],
    [itemName, 'GET', requestURL],
    [itemName, 'POST', requestURL + '?extra'],
    [itemName, 'POST', requestURL + '?'],
    [itemName, 'POST', requestURL + '#extra'],
    [itemName, 'POST', requestURL + '/fixture'],
    [itemName, 'POST', 'https://localhost:9198/iam/v1/accessBindings'],
  ]) assert.equal(matchesRefusalRequest(...request), false);
});

test('SRCI04 requires one successful admission and seals on any duplicate', () => {
  const gate = createRefusalGate();
  const {counts, executions} = resultFixture();
  assert.equal(gate.acceptsResult(counts, executions), false);
  assert.equal(gate.admit(itemName, 'POST', requestURL), true);
  assert.equal(gate.acceptsResult(counts, executions), true);
  assert.equal(gate.admit(itemName, 'POST', requestURL), false);
  assert.equal(gate.acceptsResult(counts, executions), false);

  const denied = createRefusalGate();
  assert.equal(denied.admit(itemName, 'POST', requestURL + '?extra'), false);
  assert.equal(denied.admit(itemName, 'POST', requestURL), false);
  assert.equal(denied.acceptsResult(counts, executions), false);
});

test('SRCI04 receipt requires the sole refusal and all five passing assertions', () => {
  const gate = createRefusalGate();
  assert.equal(gate.admit(itemName, 'POST', requestURL), true);
  for (const change of [
    ({counts}) => { counts.requests = 2; },
    ({counts}) => { counts.assertions = 4; },
    ({counts}) => { counts.failureCount = 1; },
    ({counts}) => { counts.missing = [itemName]; },
    ({executions}) => { executions.push(executions[0]); },
    ({executions: [row]}) => { row.item.name = 'srci04-grant-old-admin'; },
    ({executions: [row]}) => { row.sourceLeafIndex = 1; },
    ({executions: [row]}) => { row.actualExpectedOrigin = false; },
    ({executions: [row]}) => { row.response.code = 200; },
    ({executions: [row]}) => { row.requestError = {code: 'TRANSPORT_ERROR'}; },
    ({executions: [row]}) => { row.assertions.pop(); },
    ({executions: [row]}) => { row.assertions[1].assertion = 'assertion-0'; },
    ({executions: [row]}) => { row.assertions[2].error = {}; },
    ({executions: [row]}) => { row.assertions[3].skipped = true; },
    ({executions: [row]}) => { delete row.assertions[4]; },
  ]) {
    const result = resultFixture();
    change(result);
    assert.equal(gate.acceptsResult(result.counts, result.executions), false);
  }
});
