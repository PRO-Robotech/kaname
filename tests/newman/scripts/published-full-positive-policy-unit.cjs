// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const {publishedFullPositivePolicy: policy} = require('./run-rid-native.cjs');

const origin = 'https://localhost:9098';
const names = ['register-child', 'plan-publication', 'apply-publication'].map(step => `${policy.caseId} :: ${step}`);
const urls = [
  '/iam/v1/childRegistrations:register',
  '/iam/v1/catalog/modules/erp:planPublication',
  '/iam/v1/catalog/modules/erp:applyPublication',
].map(route => origin + route);
const source = fs.readFileSync(path.join(__dirname, '../collections/owned', policy.basename));
const collectionSHA256 = crypto.createHash('sha256').update(source).digest('hex');
const collection = JSON.parse(source);

function admit(gate, index) {
  return gate.admit(names[index], 'POST', urls[index]);
}

function executions() {
  return [2, 2, 3].map(checks => ({
    actualExpectedOrigin: true,
    response: {code: 200},
    assertions: Array(checks).fill({skipped: false}),
  }));
}

test('requires the complete pinned collection and own fixture origin', () => {
  assert.equal(policy.matchesSource(collectionSHA256, origin, collection), true);
  assert.equal(policy.matchesSource('0'.repeat(64), origin, collection), false);
  assert.equal(policy.matchesSource(collectionSHA256, 'https://localhost:9198', collection), false);
  const changed = structuredClone(collection);
  changed.item[0].item.reverse();
  assert.equal(policy.matchesSource(collectionSHA256, origin, changed), false);
});

test('admits each POST once and in the declared order', () => {
  const gate = policy.createGate();
  assert.equal(admit(gate, 0), true);
  assert.equal(admit(gate, 1), true);
  assert.equal(admit(gate, 2), true);
  assert.equal(gate.acceptsResult(executions()), true);
  assert.equal(admit(gate, 2), false);
  assert.equal(gate.acceptsResult(executions()), false);
  assert.equal(admit(policy.createGate(), 1), false);
  assert.equal(policy.createGate().admit(names[0], 'GET', urls[0]), false);
  assert.equal(policy.createGate().admit(names[0], 'POST', urls[0] + '?other=true'), false);
  assert.equal(policy.createGate().admit(names[0], 'POST', urls[0].replace('localhost', '127.0.0.1')), false);
});

test('requires three HTTP 200 responses and two, two, then three assertions', () => {
  const gate = policy.createGate();
  for (const index of names.keys()) assert.equal(admit(gate, index), true);
  const rows = executions();
  rows[2].response.code = 500;
  assert.equal(gate.acceptsResult(rows), false);
  rows[2].response.code = 200;
  rows[2].assertions.pop();
  assert.equal(gate.acceptsResult(rows), false);
  assert.equal(gate.acceptsResult(executions().reverse()), false);
});

test('binds only the planned digest and exact Apply ID without tokens or response bodies', () => {
  const plan = {modelRevision: '2', modelDigest: 'sha256:' + 'b'.repeat(64), stateToken: 'private'};
  const apply = {id: 'iop00000000000000001', done: true, response: {unexpected: 'private'}};
  const rows = names.map((name, i) => ({item: {name}, response: {json: () => [null, plan, apply][i]}}));
  assert.deepEqual(policy.observedApply(rows), {operationId: apply.id, planDigest: plan.modelDigest});
  assert.throws(() => policy.observedApply([...rows].reverse()));
  assert.throws(() => policy.observedApply(rows.slice(1)));
  for (const [obj, field, invalid] of [
    [plan, 'modelRevision', '3'], [plan, 'modelDigest', 'other'], [apply, 'id', 'other'],
    [apply, 'done', false], [apply, 'error', {code: 9}],
  ]) {
    const saved = obj[field];
    obj[field] = invalid;
    assert.throws(() => policy.observedApply(rows));
    obj[field] = saved;
  }
});

test('requires the exact closed private fixture variables', () => {
  const fixture = fs.readFileSync(path.resolve(__dirname,
    '../../../cmd/kaname/catalog_publication_replicas_integration_test.go'), 'utf8');
  const fixtureDocument = fixture.match(/const replicaPublicationDocument = `([^`]*)`/)[1];
  const variables = {
    jwtRIDOperator: 'synthetic-operator',
    publishedFullChildId: 'public-parent/candidate',
    publishedFullDocumentBase64: Buffer.from(fixtureDocument).toString('base64'),
  };
  assert.equal(policy.matchesPrivateVariables(variables), true);
  assert.equal(policy.matchesPrivateVariables({...variables, extra: 'unexpected'}), false);
  assert.equal(policy.matchesPrivateVariables({...variables, publishedFullChildId: 'other/child'}), false);
  assert.equal(policy.matchesPrivateVariables({...variables, publishedFullDocumentBase64: 'A'.repeat(284)}), false);
});
