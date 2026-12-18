// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';
// This client runs a generated, reviewed RID collection against a live fixture.
// Only the sanitized actual execution census goes to stdout; no reporters,
// response bodies, request headers, environment exports or arbitrary errors.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const digest = (b) => crypto.createHash('sha256').update(b).digest('hex');
const fail = (kind) => {
  process.stdout.write(JSON.stringify({schemaVersion: 1, ok: false, kind}) + '\n');
  process.exitCode = 1;
};
// Canonical v1 records: kind TAB relative ASCII path TAB octal mode TAB
// digest/resolved-relative-target/- LF; byte-sort complete records. Bounded
// traversal includes all install/dependency files, directories and internal links.
function toolTree(root) {
  root = fs.realpathSync(root);
  let count = 0, bytes = 0, files = 0;
  const entries = [], regular = new Set();
  const safe = (s) => s.length <= 4096 && /^[\x20-\x7e]+$/.test(s);
  function visit(dir, depth) {
    if (depth > 128) throw new Error('tree-depth');
    const handle = fs.opendirSync(dir);
    try {
      let entry;
      while ((entry = handle.readSync()) !== null) {
        if (++count > 32768) throw new Error('tree-count');
        const absolute = path.join(dir, entry.name), relative = path.relative(root, absolute);
        if (!safe(relative)) throw new Error('tree-path');
        const stat = fs.lstatSync(absolute), mode = (stat.mode & 0o777).toString(8).padStart(3, '0');
        let kind, value;
        if (stat.isSymbolicLink()) {
          value = path.relative(root, fs.realpathSync(absolute));
          if (value === '..' || value.startsWith('../') || path.isAbsolute(value) || !safe(value)) throw new Error('tree-link');
          kind = 'S';
        } else if (stat.isDirectory()) { kind = 'D'; value = '-'; }
        else if (stat.isFile()) {
          if (stat.size > 32 * 1048576 || (bytes += stat.size) > 256 * 1048576) throw new Error('tree-bytes');
          const fd = fs.openSync(absolute, 'r');
          const hash = crypto.createHash('sha256'), buffer = Buffer.alloc(65536);
          let seen = 0;
          try { let got; while ((got = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0) {
            seen += got; if (seen > 32 * 1048576) throw new Error('tree-file'); hash.update(buffer.subarray(0, got));
          }} finally { fs.closeSync(fd); }
          if (seen !== stat.size) throw new Error('tree-drift');
          kind = 'F'; value = hash.digest('hex'); files++; regular.add(absolute);
        } else throw new Error('tree-special');
        entries.push(kind + '\t' + relative + '\t' + mode + '\t' + value + '\n');
        if (kind === 'D') visit(absolute, depth + 1);
      }
    } finally { handle.closeSync(); }
  }
  visit(root, 0);
  if (!files) throw new Error('tree-empty');
  entries.sort();
  return {sha256: digest(Buffer.from(entries.join(''))), files, bytes, regular, root};
}
function assertCache(tree) {
  const runner = fs.realpathSync(__filename);
  for (const file of Object.keys(require.cache)) {
    const actual = fs.realpathSync(file);
    if (actual !== runner && !tree.regular.has(actual)) throw new Error('unattested-require-cache');
  }
}
// Keep this fixed profile in the attested runner file.
const srci04RefusalPolicy = (() => {
  const caseId = 'IAM-ROL-GET-SRCI04-OLD-ID-REFUSED';
  const refusalSource = Object.freeze({
    caseId,
    basename: 'iam-role-srci04-refusal.postman_collection.json',
    collectionSHA256: '6bdc1ec88fcfe92771b42d534685889c6fc05a32934785131db50b4388c42512',
    publicOrigin: 'https://localhost:9098',
  });
  const itemName = caseId + ' :: srci04-grant-old-admin';
  const requestPath = '/iam/v1/accessBindings';
  const requestBody = '{"subjectType": "user", "subjectId": "{{userNOBId}}", ' +
    '"roleId": "{{systemAdminRolePrevId}}", "scopeType": "iam.cluster", ' +
    '"scopeId": "cluster_root", "target": {"allInScope": {}}}';

  function matchesRefusalSource({caseId, basename, collectionSHA256, publicOrigin, collection}) {
    if (caseId !== refusalSource.caseId || basename !== refusalSource.basename ||
        collectionSHA256 !== refusalSource.collectionSHA256 || publicOrigin !== refusalSource.publicOrigin ||
        !Array.isArray(collection?.item) || collection.item.length !== 1 ||
        !Array.isArray(collection.variable) || collection.variable.length !== 0) return false;
    const [folder] = collection.item;
    if (typeof folder?.name !== 'string' || !folder.name.startsWith(caseId + ' — ') ||
        folder.request !== undefined || !Array.isArray(folder.item) || folder.item.length !== 1) return false;
    const [item] = folder.item;
    return item?.name === itemName && item.item === undefined &&
      item.request?.method === 'POST' && item.request.url?.raw === '{{baseUrl}}' + requestPath &&
      item.request.body?.mode === 'raw' && item.request.body.raw === requestBody;
  }

  function matchesRefusalRequest(name, method, rawURL) {
    return name === itemName && method === 'POST' && rawURL === refusalSource.publicOrigin + requestPath;
  }

  const expectedCounts = Object.freeze({
    declaredRequests: 1, uniqueRequests: 1, requests: 1, assertions: 5,
    unanswered: 0, failed: 0, skipped: 0, failureCount: 0, wrongOrigin: 0,
    unexpectedItems: 0, emptyAssertionRequests: 0,
  });
  const assertionNames = ['assertion-0', 'assertion-1', 'assertion-2', 'assertion-3', 'assertion-4'];

  function matchesRefusalResult(counts, executions) {
    if (!counts || !Object.entries(expectedCounts).every(([key, value]) => counts[key] === value) ||
        !Array.isArray(counts.missing) || counts.missing.length !== 0 ||
        !Array.isArray(executions) || executions.length !== 1) return false;
    const [execution] = executions;
    if (execution?.item?.name !== itemName || execution.sourceLeafIndex !== 0 ||
        execution.request?.method !== 'POST' || execution.actualExpectedOrigin !== true ||
        execution.response?.code !== 403 || Object.hasOwn(execution, 'requestError') ||
        !Array.isArray(execution.assertions) || execution.assertions.length !== assertionNames.length) return false;
    return assertionNames.every((name, index) => {
      const assertion = execution.assertions[index];
      return assertion?.assertion === name && assertion.skipped === false &&
        Object.hasOwn(assertion, 'assertion') && Object.hasOwn(assertion, 'skipped') &&
        Object.keys(assertion).length === 2;
    });
  }

  // Call admit from beforeRequest and stop synchronously on false. The summary
  // checks the same exact request without consuming another admission attempt.
  function createRefusalGate() {
    let attempts = 0;
    let admitted = false;
    return {
      admit(name, method, rawURL) {
        attempts++;
        if (attempts !== 1) return false;
        admitted = matchesRefusalRequest(name, method, rawURL);
        return admitted;
      },
      acceptsResult(counts, executions) {
        return attempts === 1 && admitted && matchesRefusalResult(counts, executions);
      },
    };
  }
  function matchesPrivateVariables(variables) {
    if (!variables || typeof variables !== 'object' || Array.isArray(variables)) return false;
    const required = ['jwtRIDOperator', 'systemAdminRolePrevId', 'systemViewerRolePrevId', 'userNOBId'];
    return Object.keys(variables).sort().join(',') === required.join(',') &&
      required.every((key) => typeof variables[key] === 'string' && variables[key].length > 0) &&
      Buffer.byteLength(variables.jwtRIDOperator, 'utf8') <= 16384 &&
      ['systemAdminRolePrevId', 'systemViewerRolePrevId', 'userNOBId'].every((key) =>
        /^[A-Za-z0-9_-]{1,128}$/.test(variables[key]));
  }
  return {refusalSource, matchesRefusalSource, matchesRefusalRequest, createRefusalGate, matchesPrivateVariables};
})();
const srci04FollowupPolicy = (() => {
  const followupSource = Object.freeze({
    basename: 'iam-role-srci04-followup.postman_collection.json',
    collectionSHA256: '059621018867ed4494e38d17927c74126cf90b2083e15953f885f46b839909e1',
    publicOrigin: srci04RefusalPolicy.refusalSource.publicOrigin,
  });
  const readsCase = srci04RefusalPolicy.refusalSource.caseId;
  const controlsCase = 'IAM-ROL-AB-SRCI08-SUPERUSER-NEW-ID';
  const folders = [
    {caseId: readsCase, offset: 0, leaves: [
      {name: 'srci04-get-old-admin', method: 'GET', path: '/iam/v1/roles/', id: 'systemAdminRolePrevId', status: 404, checks: 4},
      {name: 'srci04-get-old-viewer', method: 'GET', path: '/iam/v1/roles/', id: 'systemViewerRolePrevId', status: 400, checks: 4},
    ]},
    {caseId: controlsCase, offset: 2, leaves: [
      {name: 'srci08-list', method: 'GET', path: '/iam/v1/roles?pageSize=1000', status: 200, checks: 5},
      {name: 'srci08b-viewer-refused', method: 'POST', path: '/iam/v1/accessBindings', status: 400, checks: 4},
      {name: 'srci08-admin-granted', method: 'POST', path: '/iam/v1/accessBindings', status: 200, checks: 1},
      {name: 'assert-op-success', method: 'GET', path: '/operations/', id: 'srci08OpId', status: 200, checks: 2, poll: true},
      {name: 'srci08-get-binding', method: 'GET', path: '/iam/v1/accessBindings/', id: 'srci08AcbId', status: 200, checks: 3},
      {name: 'srci08-cleanup', method: 'DELETE', path: '/iam/v1/accessBindings/', id: 'srci08AcbId', status: 200, checks: 1},
      {name: 'assert-op-success #2', method: 'GET', path: '/operations/', id: 'srci08DelOpId', status: 200, checks: 2, poll: true},
    ]},
  ];
  const pollCap = 50;
  const operationId = /^iop[0-9abcdefghjkmnpqrstvwxyz]{17}$/;
  const bindingId = /^acb[0-9abcdefghjkmnpqrstvwxyz]{17}$/;
  const emptyCounts = ['unanswered', 'failed', 'skipped', 'failureCount', 'wrongOrigin',
    'unexpectedItems', 'emptyAssertionRequests'];

  function selects(caseId, basename) {
    return basename === followupSource.basename && folders.some(folder => folder.caseId === caseId);
  }

  function matchesSource({caseId, basename, collectionSHA256, publicOrigin, collection}) {
    if (!selects(caseId, basename) || collectionSHA256 !== followupSource.collectionSHA256 ||
        publicOrigin !== followupSource.publicOrigin ||
        !Array.isArray(collection?.item) || collection.item.length !== folders.length ||
        !Array.isArray(collection.variable) || collection.variable.length !== 0) return false;
    return folders.every(({caseId, leaves}, folderIndex) => {
      const folder = collection.item[folderIndex];
      if (typeof folder?.name !== 'string' || !folder.name.startsWith(caseId + ' — ') ||
          folder.request !== undefined || !Array.isArray(folder.item) || folder.item.length !== leaves.length) return false;
      return leaves.every((leaf, index) => {
        const item = folder.item[index];
        const idTemplate = leaf.id ? '{{' + leaf.id + '}}' : '';
        return item?.name === caseId + ' :: ' + leaf.name && item.item === undefined &&
          item.request?.method === leaf.method && item.request.url?.raw === '{{baseUrl}}' + leaf.path + idTemplate;
      });
    });
  }

  function createGate(caseId, {systemAdminRolePrevId, systemViewerRolePrevId}) {
    const folder = folders.find(entry => entry.caseId === caseId);
    if (!folder) throw new Error('invalid-srci04-followup-case');
    const ids = {systemAdminRolePrevId, systemViewerRolePrevId};
    let refused = false;
    let active = null;
    let leafIndex = 0;
    let waits = 0;
    const records = [];

    function reject() {
      refused = true;
      return false;
    }

    function admit(name, method, rawURL) {
      const leaf = folder.leaves[leafIndex];
      if (refused || active || !leaf || (leaf.id && !ids[leaf.id])) return reject();
      const resolvedURL = followupSource.publicOrigin + leaf.path + (leaf.id ? ids[leaf.id] : '');
      if (name !== caseId + ' :: ' + leaf.name || method !== leaf.method || rawURL !== resolvedURL) return reject();
      active = {leaf, name, rawURL, sourceLeafIndex: folder.offset + leafIndex};
      return true;
    }

    function observe(error, name, response) {
      if (refused || !active || error || name !== active.name || response?.code !== active.leaf.status) return reject();
      const {leaf} = active;
      let waiting = false;
      try {
        if (leaf.name === 'srci08-admin-granted') {
          const body = response.json();
          if (typeof body?.id !== 'string' || !operationId.test(body.id) ||
              typeof body.metadata?.accessBindingId !== 'string' || !bindingId.test(body.metadata.accessBindingId)) return reject();
          ids.srci08OpId = body.id;
          ids.srci08AcbId = body.metadata.accessBindingId;
        }
        if (leaf.name === 'srci08-cleanup') {
          const body = response.json();
          if (typeof body?.id !== 'string' || !operationId.test(body.id) || body.id === ids.srci08OpId) return reject();
          ids.srci08DelOpId = body.id;
        }
        if (leaf.poll) {
          const body = response.json();
          if (body?.id !== ids[leaf.id] || (body.done !== undefined && typeof body.done !== 'boolean')) return reject();
          waiting = body.done !== true;
          if (waiting ? waits >= pollCap : (!body.response || body.error)) return reject();
        }
      } catch (_) {
        return reject();
      }

      records.push({...active, checks: waiting ? 1 : leaf.checks});
      active = null;
      if (waiting) {
        waits++;
      } else {
        waits = 0;
        leafIndex++;
      }
      return true;
    }

    function matchesExecution(index, name, method, rawURL) {
      const record = records[index];
      return !!record && name === record.name && method === record.leaf.method && rawURL === record.rawURL;
    }

    function acceptsResult(counts, executions) {
      if (refused || active || leafIndex !== folder.leaves.length || !counts ||
          counts.declaredRequests !== folder.leaves.length || counts.uniqueRequests !== folder.leaves.length ||
          counts.requests !== records.length || !emptyCounts.every(key => counts[key] === 0) ||
          !Array.isArray(counts.missing) || counts.missing.length !== 0 ||
          !Array.isArray(executions) || executions.length !== records.length) return false;
      let assertionCount = 0;
      for (const [index, record] of records.entries()) {
        const execution = executions[index];
        if (execution?.item?.name !== record.name || execution.sourceLeafIndex !== record.sourceLeafIndex ||
            execution.request?.method !== record.leaf.method || execution.response?.code !== record.leaf.status ||
            execution.actualExpectedOrigin !== true || Object.hasOwn(execution, 'requestError') ||
            !Array.isArray(execution.assertions) || execution.assertions.length !== record.checks) return false;
        for (const [number, assertion] of execution.assertions.entries()) {
          if (assertion?.assertion !== 'assertion-' + number || assertion.skipped !== false ||
              !Object.hasOwn(assertion, 'assertion') || !Object.hasOwn(assertion, 'skipped') ||
              Object.keys(assertion).length !== 2) return false;
        }
        assertionCount += record.checks;
      }
      return counts.assertions === assertionCount;
    }

    return {admit, observe, matchesExecution, acceptsResult};
  }

  return {followupSource, selects, matchesSource, createGate};
})();
const expiredKeyCase = 'registry-installation-rid01-EXPIRED-KEY-REFUSAL';
const rid01Cases = new Set(['CLEAN-BEFORE','CLEAN-INSTALLED','S1-EXACT-IDENTITIES','RENEWAL-BEFORE',
  'EXPIRED-ACCESS-TOKEN','RENEWAL-AFTER','EXPIRED-KEY-REFUSAL','VALID-KEY-TWIN']
  .map(x => 'registry-installation-rid01-' + x));
const rid03Actors = Object.freeze({
  "registry-installation-rid03-S1-GRANT-ACT": "I",
  "registry-installation-rid03-S1-GRANT-VERIFY": "O",
  "registry-installation-rid03-S1-ROLE-DENIED-ACT": "I",
  "registry-installation-rid03-S1-ROLE-DENIED-VERIFY": "O",
  "registry-installation-rid03-S1-ROLE-TWIN-ACT": "I",
  "registry-installation-rid03-S1-ROLE-TWIN-VERIFY": "O",
  "registry-installation-rid03-S1-TARGET-DENIED-ACT": "I",
  "registry-installation-rid03-S1-TARGET-DENIED-VERIFY": "O",
  "registry-installation-rid03-S1-TARGET-TWIN-ACT": "I",
  "registry-installation-rid03-S1-TARGET-TWIN-VERIFY": "O",
  "registry-installation-rid03-S1-SUBJECT-DENIED-ACT": "I",
  "registry-installation-rid03-S1-SUBJECT-DENIED-VERIFY": "O",
  "registry-installation-rid03-S1-SUBJECT-TWIN-ACT": "I",
  "registry-installation-rid03-S1-SUBJECT-TWIN-VERIFY": "O",
  "registry-installation-rid03-S1-ISSUER-GD-DENIED-ACT": "I",
  "registry-installation-rid03-S1-ISSUER-GD-DENIED-VERIFY": "O",
  "registry-installation-rid03-S1-CREATOR-GD-TWIN-ACT": "C",
  "registry-installation-rid03-S1-CREATOR-GD-TWIN-VERIFY": "O",
  "registry-installation-rid03-S1-AUTHENTICATED-DENIED-ACT": "I",
  "registry-installation-rid03-S1-AUTHENTICATED-DENIED-VERIFY": "O",
  "registry-installation-rid03-S1-ANONYMOUS-TWIN-ACT": "I",
  "registry-installation-rid03-S1-ANONYMOUS-TWIN-VERIFY": "O",
  "registry-installation-rid03-S2-GRANT-ACT": "I",
  "registry-installation-rid03-S2-GRANT-VERIFY": "O",
  "registry-installation-rid03-S2-ROLE-DENIED-ACT": "I",
  "registry-installation-rid03-S2-ROLE-DENIED-VERIFY": "O",
  "registry-installation-rid03-S2-ROLE-TWIN-ACT": "I",
  "registry-installation-rid03-S2-ROLE-TWIN-VERIFY": "O",
  "registry-installation-rid03-S2-TARGET-DENIED-ACT": "I",
  "registry-installation-rid03-S2-TARGET-DENIED-VERIFY": "O",
  "registry-installation-rid03-S2-TARGET-TWIN-ACT": "I",
  "registry-installation-rid03-S2-TARGET-TWIN-VERIFY": "O",
  "registry-installation-rid03-S2-SUBJECT-DENIED-ACT": "I",
  "registry-installation-rid03-S2-SUBJECT-DENIED-VERIFY": "O",
  "registry-installation-rid03-S2-SUBJECT-TWIN-ACT": "I",
  "registry-installation-rid03-S2-SUBJECT-TWIN-VERIFY": "O",
  "registry-installation-rid03-S2-ISSUER-GD-DENIED-ACT": "I",
  "registry-installation-rid03-S2-ISSUER-GD-DENIED-VERIFY": "O",
  "registry-installation-rid03-S2-CREATOR-GD-TWIN-ACT": "C",
  "registry-installation-rid03-S2-CREATOR-GD-TWIN-VERIFY": "O",
  "registry-installation-rid03-S2-AUTHENTICATED-DENIED-ACT": "I",
  "registry-installation-rid03-S2-AUTHENTICATED-DENIED-VERIFY": "O",
  "registry-installation-rid03-S2-ANONYMOUS-TWIN-ACT": "I",
  "registry-installation-rid03-S2-ANONYMOUS-TWIN-VERIFY": "O"
});
const rid04Actors=Object.freeze({
  "registry-installation-rid04-S1-BEFORE-RETIREMENT": "O",
  "registry-installation-rid04-S1-RETIRED-DENIED-ACT": "I",
  "registry-installation-rid04-S1-RETIRED-DENIED-VERIFY": "O",
  "registry-installation-rid04-S1-REFUSED-APPLY-SNAPSHOT": "O",
  "registry-installation-rid04-S1-RESTORED-GRANT-ACT": "I",
  "registry-installation-rid04-S1-RESTORED-GRANT-VERIFY": "O",
  "registry-installation-rid04-S1-RESTORED-REAPPLY": "O",
  "registry-installation-rid04-S2-BEFORE-RETIREMENT": "O",
  "registry-installation-rid04-S2-RETIRED-DENIED-ACT": "I",
  "registry-installation-rid04-S2-RETIRED-DENIED-VERIFY": "O",
  "registry-installation-rid04-S2-REFUSED-APPLY-SNAPSHOT": "O",
  "registry-installation-rid04-S2-RESTORED-GRANT-ACT": "I",
  "registry-installation-rid04-S2-RESTORED-GRANT-VERIFY": "O",
  "registry-installation-rid04-S2-RESTORED-REAPPLY": "O"
});
const rid05Actors=Object.freeze({
  "registry-installation-rid05-S1-KEYS-AND-REFERENCES-CLEAN": "O",
  "registry-installation-rid05-S1-DELETED-C-SNAPSHOT": "O",
  "registry-installation-rid05-S1-OLD-C-TOKEN-REFUSED": "A",
  "registry-installation-rid05-S1-DELETED-C-GRANT-ACT": "I",
  "registry-installation-rid05-S1-DELETED-C-GRANT-VERIFY": "O",
  "registry-installation-rid05-S1-SAME-NAME-C2-SNAPSHOT": "O",
  "registry-installation-rid05-S1-C2-NO-REVIVAL-ACT": "I",
  "registry-installation-rid05-S1-C2-NO-REVIVAL-VERIFY": "O",
  "registry-installation-rid05-S1-ACTIVE-DELEGATE-DELETE-ACT": "O",
  "registry-installation-rid05-S1-ACTIVE-DELEGATE-DELETE-VERIFY": "O",
  "registry-installation-rid05-S1-REVOKE-ONLY-DELETE-TWIN-ACT": "O",
  "registry-installation-rid05-S1-REVOKE-ONLY-DELETE-TWIN-VERIFY": "O",
  "registry-installation-rid05-S1-EXPLICIT-C2-RECOVERY-ACT": "I",
  "registry-installation-rid05-S1-EXPLICIT-C2-RECOVERY-VERIFY": "O",
  "registry-installation-rid05-S1-RECOVERY-REAPPLY": "O",
  "registry-installation-rid05-S2-KEYS-AND-REFERENCES-CLEAN": "O",
  "registry-installation-rid05-S2-DELETED-C-SNAPSHOT": "O",
  "registry-installation-rid05-S2-OLD-C-TOKEN-REFUSED": "A",
  "registry-installation-rid05-S2-DELETED-C-GRANT-ACT": "I",
  "registry-installation-rid05-S2-DELETED-C-GRANT-VERIFY": "O",
  "registry-installation-rid05-S2-SAME-NAME-C2-SNAPSHOT": "O",
  "registry-installation-rid05-S2-C2-NO-REVIVAL-ACT": "I",
  "registry-installation-rid05-S2-C2-NO-REVIVAL-VERIFY": "O",
  "registry-installation-rid05-S2-ACTIVE-DELEGATE-DELETE-ACT": "O",
  "registry-installation-rid05-S2-ACTIVE-DELEGATE-DELETE-VERIFY": "O",
  "registry-installation-rid05-S2-REVOKE-ONLY-DELETE-TWIN-ACT": "O",
  "registry-installation-rid05-S2-REVOKE-ONLY-DELETE-TWIN-VERIFY": "O",
  "registry-installation-rid05-S2-EXPLICIT-C2-RECOVERY-ACT": "I",
  "registry-installation-rid05-S2-EXPLICIT-C2-RECOVERY-VERIFY": "O",
  "registry-installation-rid05-S2-RECOVERY-REAPPLY": "O"
});
const rid11Actors=Object.freeze({
  "registry-installation-rid11-CREDENTIAL-MISSING-S1-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S1-ABSENT-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S1-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S1-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S1-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S1-ACTIVE-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S1-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S1-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S2-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S2-ABSENT-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S2-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S2-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S2-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S2-ACTIVE-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S2-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-MISSING-S2-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ABSENT-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ACTIVE-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S1-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ABSENT-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ACTIVE-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-CREDENTIAL-UNREADABLE-S2-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-DELETED-CREATOR-S1-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-DELETED-CREATOR-S1-ABSENT-NEGATIVE-KEY-REVOKED-C-LIVE": "O",
  "registry-installation-rid11-DELETED-CREATOR-S1-ABSENT-NEGATIVE-AFTER": "A",
  "registry-installation-rid11-DELETED-CREATOR-S1-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-DELETED-CREATOR-S1-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-DELETED-CREATOR-S1-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-DELETED-CREATOR-S1-ACTIVE-NEGATIVE-KEY-REVOKED-C-LIVE": "O",
  "registry-installation-rid11-DELETED-CREATOR-S1-ACTIVE-NEGATIVE-AFTER": "A",
  "registry-installation-rid11-DELETED-CREATOR-S1-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-DELETED-CREATOR-S1-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-DELETED-CREATOR-S2-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-DELETED-CREATOR-S2-ABSENT-NEGATIVE-KEY-REVOKED-C-LIVE": "O",
  "registry-installation-rid11-DELETED-CREATOR-S2-ABSENT-NEGATIVE-AFTER": "A",
  "registry-installation-rid11-DELETED-CREATOR-S2-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-DELETED-CREATOR-S2-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-DELETED-CREATOR-S2-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-DELETED-CREATOR-S2-ACTIVE-NEGATIVE-KEY-REVOKED-C-LIVE": "O",
  "registry-installation-rid11-DELETED-CREATOR-S2-ACTIVE-NEGATIVE-AFTER": "A",
  "registry-installation-rid11-DELETED-CREATOR-S2-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-DELETED-CREATOR-S2-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-REVOKED-KEY-S1-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-REVOKED-KEY-S1-ABSENT-NEGATIVE-AFTER": "A",
  "registry-installation-rid11-REVOKED-KEY-S1-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-REVOKED-KEY-S1-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-REVOKED-KEY-S1-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-REVOKED-KEY-S1-ACTIVE-NEGATIVE-AFTER": "A",
  "registry-installation-rid11-REVOKED-KEY-S1-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-REVOKED-KEY-S1-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-REVOKED-KEY-S2-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-REVOKED-KEY-S2-ABSENT-NEGATIVE-AFTER": "A",
  "registry-installation-rid11-REVOKED-KEY-S2-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-REVOKED-KEY-S2-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-REVOKED-KEY-S2-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-REVOKED-KEY-S2-ACTIVE-NEGATIVE-AFTER": "A",
  "registry-installation-rid11-REVOKED-KEY-S2-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-REVOKED-KEY-S2-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-BAD-SIGNATURE-S1-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-BAD-SIGNATURE-S1-ABSENT-NEGATIVE-AFTER": "A",
  "registry-installation-rid11-BAD-SIGNATURE-S1-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-BAD-SIGNATURE-S1-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-BAD-SIGNATURE-S1-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-BAD-SIGNATURE-S1-ACTIVE-NEGATIVE-AFTER": "A",
  "registry-installation-rid11-BAD-SIGNATURE-S1-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-BAD-SIGNATURE-S1-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-BAD-SIGNATURE-S2-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-BAD-SIGNATURE-S2-ABSENT-NEGATIVE-AFTER": "A",
  "registry-installation-rid11-BAD-SIGNATURE-S2-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-BAD-SIGNATURE-S2-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-BAD-SIGNATURE-S2-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-BAD-SIGNATURE-S2-ACTIVE-NEGATIVE-AFTER": "A",
  "registry-installation-rid11-BAD-SIGNATURE-S2-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-BAD-SIGNATURE-S2-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-AUTHORITY-S1-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-AUTHORITY-S1-ABSENT-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-AUTHORITY-S1-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-AUTHORITY-S1-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-AUTHORITY-S1-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-AUTHORITY-S1-ACTIVE-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-AUTHORITY-S1-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-AUTHORITY-S1-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-AUTHORITY-S2-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-AUTHORITY-S2-ABSENT-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-AUTHORITY-S2-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-AUTHORITY-S2-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-AUTHORITY-S2-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-AUTHORITY-S2-ACTIVE-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-AUTHORITY-S2-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-AUTHORITY-S2-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-BACKEND-S1-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-BACKEND-S1-ABSENT-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-BACKEND-S1-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-BACKEND-S1-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-BACKEND-S1-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-BACKEND-S1-ACTIVE-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-BACKEND-S1-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-BACKEND-S1-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-BACKEND-S2-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-BACKEND-S2-ABSENT-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-BACKEND-S2-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-BACKEND-S2-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-BACKEND-S2-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-BACKEND-S2-ACTIVE-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-BACKEND-S2-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-BACKEND-S2-ACTIVE-TWIN-AFTER": "O",
  "registry-installation-rid11-ACCOUNT-S1-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-ACCOUNT-S1-ABSENT-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-ACCOUNT-S1-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-ACCOUNT-S1-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-CENSUS-S2-ABSENT-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-CENSUS-S2-ABSENT-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-CENSUS-S2-ABSENT-TWIN-BEFORE": "O",
  "registry-installation-rid11-CENSUS-S2-ABSENT-TWIN-AFTER": "O",
  "registry-installation-rid11-CENSUS-S2-ACTIVE-NEGATIVE-BEFORE": "O",
  "registry-installation-rid11-CENSUS-S2-ACTIVE-NEGATIVE-AFTER": "O",
  "registry-installation-rid11-CENSUS-S2-ACTIVE-TWIN-BEFORE": "O",
  "registry-installation-rid11-CENSUS-S2-ACTIVE-TWIN-AFTER": "O"
});
function issuanceCase(caseId){
 if(rid11Actors[caseId]==='A')return {variable:'rid11IssuanceOrigin',leaf:'input-standing-key-token-refusal'};
 if(caseId===expiredKeyCase)return {variable:'rid01IssuanceOrigin',leaf:'expired-standing-key-token-refusal'};
 if(caseId==='registry-installation-rid05-S1-OLD-C-TOKEN-REFUSED'||caseId==='registry-installation-rid05-S2-OLD-C-TOKEN-REFUSED')return {variable:'rid05IssuanceOrigin',leaf:'old-standing-key-token-refusal'};
 return null;
}
const rid06Actors=Object.freeze({
  "registry-installation-rid06-S1-BEFORE-REVOKE": "O",
  "registry-installation-rid06-S1-REVOKE-ACT": "O",
  "registry-installation-rid06-S1-AFTER-REVOKE": "O",
  "registry-installation-rid06-S1-SEQUENTIAL-BEFORE-REVOKE": "O",
  "registry-installation-rid06-S1-SEQUENTIAL-AFTER-OVERLAP": "O",
  "registry-installation-rid06-S1-AFTER-SEQUENTIAL-REFUSAL": "O",
  "registry-installation-rid06-S1-NO-REVOKE-BEFORE": "O",
  "registry-installation-rid06-S1-NO-REVOKE-TWIN": "O",
  "registry-installation-rid06-S1-RECOVERY-BEFORE-REVOKE": "O",
  "registry-installation-rid06-S1-RECOVERY-AFTER-REVOKE": "O",
  "registry-installation-rid06-S1-EXPLICIT-CREATE-ACT": "C",
  "registry-installation-rid06-S1-EXPLICIT-CREATE-VERIFY": "O",
  "registry-installation-rid06-S1-RECOVERY-REAPPLY": "O",
  "registry-installation-rid06-S1-EXPLICIT-RECOVERY-ACT": "I",
  "registry-installation-rid06-S1-EXPLICIT-RECOVERY-VERIFY": "O",
  "registry-installation-rid06-S2-BEFORE-REVOKE": "O",
  "registry-installation-rid06-S2-REVOKE-ACT": "O",
  "registry-installation-rid06-S2-AFTER-REVOKE": "O",
  "registry-installation-rid06-S2-SEQUENTIAL-BEFORE-REVOKE": "O",
  "registry-installation-rid06-S2-SEQUENTIAL-AFTER-OVERLAP": "O",
  "registry-installation-rid06-S2-AFTER-SEQUENTIAL-REFUSAL": "O",
  "registry-installation-rid06-S2-NO-REVOKE-BEFORE": "O",
  "registry-installation-rid06-S2-NO-REVOKE-TWIN": "O",
  "registry-installation-rid06-S2-RECOVERY-BEFORE-REVOKE": "O",
  "registry-installation-rid06-S2-RECOVERY-AFTER-REVOKE": "O",
  "registry-installation-rid06-S2-EXPLICIT-CREATE-ACT": "C",
  "registry-installation-rid06-S2-EXPLICIT-CREATE-VERIFY": "O",
  "registry-installation-rid06-S2-RECOVERY-REAPPLY": "O",
  "registry-installation-rid06-S2-EXPLICIT-RECOVERY-ACT": "I",
  "registry-installation-rid06-S2-EXPLICIT-RECOVERY-VERIFY": "O"
});
function clientSecretNames(stem, caseId, variables) {
  if (!caseId.startsWith(stem + '-') || caseId.length === stem.length + 1 ||
      !variables || typeof variables !== 'object' || Array.isArray(variables)) throw new Error('invalid-secret-policy');
  const names = ['jwtRIDOperator'];
  if (stem === 'registry-installation-rid10') names.push('jwtRIDCreator');
  if (stem === 'registry-installation-rid01') {
    if (!rid01Cases.has(caseId)) throw new Error('invalid-secret-policy');
    if (caseId === 'registry-installation-rid01-EXPIRED-ACCESS-TOKEN') names.push('jwtRIDExpiredCreator');
    if (caseId === 'registry-installation-rid01-RENEWAL-AFTER') names.push('jwtRIDCreator');
    if (caseId === expiredKeyCase) names.push('rid01ClientAssertion');
  }
  if (stem === 'registry-installation-rid03') {
    if (!Object.hasOwn(rid03Actors, caseId)) throw new Error('invalid-secret-policy');
    if (rid03Actors[caseId] === 'I') names.push('jwtRIDIssuer');
    if (rid03Actors[caseId] === 'C') names.push('jwtRIDCreator');
  }
  if (stem === 'registry-installation-rid04') {
    if (!Object.hasOwn(rid04Actors,caseId)) throw new Error('invalid-secret-policy');
    if (rid04Actors[caseId] === 'I') names.push('jwtRIDIssuer');
  }
  if(stem==='registry-installation-rid05'){
    if(!Object.hasOwn(rid05Actors,caseId))throw new Error('invalid-secret-policy');
    if(rid05Actors[caseId]==='I')names.push('jwtRIDIssuer');
    if(rid05Actors[caseId]==='A')names.push('rid05ClientAssertion');
  }
  if(stem==='registry-installation-rid06'){
    if(!Object.hasOwn(rid06Actors,caseId))throw new Error('invalid-secret-policy');
    if(rid06Actors[caseId]==='I')names.push('jwtRIDIssuer');
    if(rid06Actors[caseId]==='C')names.push('jwtRIDCreator');
  }
  if(stem==='registry-installation-rid11'){
   if(!Object.hasOwn(rid11Actors,caseId))throw new Error('invalid-secret-policy');
   if(rid11Actors[caseId]==='A')names.push('rid11ClientAssertion');
  }
  if (Object.keys(variables).some(k => ((k.startsWith('jwtRID') || k === 'rid01ClientAssertion' || k==='rid05ClientAssertion'||k==='rid11ClientAssertion') && !names.includes(k)) ||
      (k==='rid11IssuanceOrigin'&&!(issuanceCase(caseId)&&issuanceCase(caseId).variable===k)) || (k === 'rid01IssuanceOrigin' && caseId !== expiredKeyCase) || (k==='rid05IssuanceOrigin' && !(issuanceCase(caseId)&&issuanceCase(caseId).variable===k))) ||
      names.some(k => typeof variables[k] !== 'string' || !variables[k] || Buffer.byteLength(variables[k],'utf8') > 16384)) {
    throw new Error('invalid-secret-policy');
  }
  return names;
}
function ownedOrigin(raw) {
  if (typeof raw !== 'string') throw new Error('invalid-origin');
  const u = new URL(raw);
  if (u.protocol !== 'https:' || !['localhost','127.0.0.1'].includes(u.hostname) ||
      u.username || u.password || u.pathname !== '/' || u.search || u.hash || !u.port ||
      (raw !== u.origin && raw !== u.origin + '/')) throw new Error('invalid-origin');
  return u;
}
function requestPolicy(caseId, publicRaw, policy, variables) {
  const publicURL = ownedOrigin(publicRaw);
  const spec=issuanceCase(caseId);
  if((Object.hasOwn(variables,'rid01IssuanceOrigin')&&(!spec||spec.variable!=='rid01IssuanceOrigin')) || (Object.hasOwn(variables,'rid05IssuanceOrigin')&&(!spec||spec.variable!=='rid05IssuanceOrigin')) || (Object.hasOwn(variables,'rid11IssuanceOrigin')&&(!spec||spec.variable!=='rid11IssuanceOrigin')))throw new Error('unexpected-policy');
  if (!spec) {
    if (policy != null || Object.hasOwn(variables,'rid01IssuanceOrigin') || Object.hasOwn(variables,'rid05IssuanceOrigin') || Object.hasOwn(variables,'rid11IssuanceOrigin')) throw new Error('unexpected-policy');
    return {publicOrigin:publicURL.origin, token:null};
  }
  if (!['9098','9198'].includes(publicURL.port)) throw new Error('invalid-public-policy');
  if (!policy || typeof policy !== 'object' || Array.isArray(policy) ||
      Object.keys(policy).sort().join(',') !== 'caseId,method,origin,path,requestName' ||
      policy.caseId !== caseId || policy.requestName !== caseId + ' :: '+spec.leaf ||
      policy.method !== 'POST' || policy.path !== '/iam/v1/token') throw new Error('invalid-token-policy');
  const tokenURL = ownedOrigin(policy.origin);
  if (policy.origin !== tokenURL.origin || tokenURL.hostname !== publicURL.hostname ||
      tokenURL.port !== (publicURL.port === '9098' ? '9096' : '9196') ||
      variables[spec.variable] !== tokenURL.origin) throw new Error('invalid-token-origin');
  return {publicOrigin:publicURL.origin, token:{...policy}};
}
// Shared by BEFORE-network admission and actual-execution receipt validation.
function allowedRequest(policy, names, name, method, rawURL) {
  try {
    if (!names.includes(name)) return false;
    const u = new URL(rawURL);
    if (u.username || u.password || u.hash) return false;
    if (policy.token && name === policy.token.requestName) {
      return method === policy.token.method && rawURL === policy.token.origin + policy.token.path;
    }
    return u.origin === policy.publicOrigin;
  } catch (_) { return false; }
}
// beforeRequest fires synchronously before runtime creates its HTTP requester.
// A mere exitCode or async stdout write would leave the outgoing request alive.
function stopBeforeNetwork() {
  try { fs.writeSync(1, '{"schemaVersion":1,"ok":false,"kind":"request-policy-denied-before-network"}\n'); }
  finally { process.exit(1); }
}
const permitFrame = 'RID_NEWMAN_PERMIT_V1\n';
function validatePermitFrame(raw, ended) {
  if (!ended || raw !== permitFrame) throw new Error('invalid-node-permit');
}
async function validatedInputACK(caseId, runId) {
  if (!fs.fstatSync(3).isFIFO() || !fs.fstatSync(4).isFIFO()) throw new Error('missing-node-protocol-pipes');
  const ack = JSON.stringify({version:1,pid:process.pid,caseId,runId}) + '\n';
  if (Buffer.byteLength(ack) > 512) throw new Error('oversized-node-ack');
  fs.writeSync(3,ack); fs.closeSync(3);
  await new Promise((resolve,reject)=>{
    let raw='',ended=false;
    const stream=fs.createReadStream(null,{fd:4,autoClose:true});
    const rejectBound = () => { try { fs.writeSync(1, '{"schemaVersion":1,"ok":false,"kind":"node-permit-rejected"}\n'); } finally { process.exit(1); } };
    const timer=setTimeout(rejectBound,15000);
    stream.on('data',chunk=>{raw+=chunk.toString('utf8');if(Buffer.byteLength(raw)>64){clearTimeout(timer);rejectBound();}});
    stream.on('end',()=>{ended=true;clearTimeout(timer);try{validatePermitFrame(raw,ended);resolve();}catch(_){reject(new Error('invalid-node-permit'));}});
    stream.on('error',()=>{clearTimeout(timer);reject(new Error('node-permit-unavailable'));});
  });
}
// Only the ordered positive requests from this exact collection may reach the fixture.
const publishedFullPositivePolicy = (() => {
  const caseId = 'IAM-PUBLISHED-FULL-POSITIVE';
  const basename = 'iam-published-full-positive.postman_collection.json';
  const collectionSHA256 = '5448c24fd688fe2366473b778fcb2520f43de09044568dabbaf5f1ac0cd68dfd';
  const publicOrigin = 'https://localhost:9098';
  const leaves = [
    ['register-child', '/iam/v1/childRegistrations:register', 2],
    ['plan-publication', '/iam/v1/catalog/modules/erp:planPublication', 2],
    ['apply-publication', '/iam/v1/catalog/modules/erp:applyPublication', 3],
  ].map(([step, route, assertions]) => ({name: caseId + ' :: ' + step, route, assertions}));

  function matchesSource(actualSHA256, origin, collection) {
    if (actualSHA256 !== collectionSHA256 || origin !== publicOrigin ||
        !Array.isArray(collection?.item) || collection.item.length !== 1 ||
        !Array.isArray(collection.variable) || collection.variable.length !== 0) return false;
    const [folder] = collection.item;
    return typeof folder?.name === 'string' && folder.name.startsWith(caseId + ' — ') &&
      folder.request === undefined && Array.isArray(folder.item) && folder.item.length === leaves.length &&
      leaves.every(({name, route}, index) => {
        const item = folder.item[index];
        return item?.name === name && item.item === undefined && item.request?.method === 'POST' &&
          item.request.url?.raw === '{{baseUrl}}' + route;
      });
  }

  function matchesPrivateVariables(variables) {
    if (!variables || typeof variables !== 'object' || Array.isArray(variables) ||
        Object.keys(variables).sort().join(',') !==
          'jwtRIDOperator,publishedFullChildId,publishedFullDocumentBase64') return false;
    const {jwtRIDOperator, publishedFullChildId, publishedFullDocumentBase64} = variables;
    if (typeof jwtRIDOperator !== 'string' || !jwtRIDOperator || Buffer.byteLength(jwtRIDOperator) > 16384 ||
        publishedFullChildId !== 'public-parent/candidate' ||
        typeof publishedFullDocumentBase64 !== 'string' || publishedFullDocumentBase64.length !== 284) return false;
    const document = Buffer.from(publishedFullDocumentBase64, 'base64');
    return document.toString('base64') === publishedFullDocumentBase64 &&
      digest(document) === '98ee34d0f866f7aeb43d3c58ccb004f9f44f5dd3960c1edcebb06374f707d901';
  }

  function matchesExecution(index, name, method, rawURL) {
    const leaf = leaves[index];
    return !!leaf && leaf.name === name && method === 'POST' && rawURL === publicOrigin + leaf.route;
  }

  function createGate() {
    let next = 0;
    return {
      admit(name, method, rawURL) {
        return matchesExecution(next++, name, method, rawURL);
      },
      matchesExecution,
      acceptsResult(executions) {
        return next === leaves.length && executions.length === leaves.length &&
          leaves.every(({assertions}, index) => {
            const row = executions[index];
            return row.actualExpectedOrigin && row.response?.code === 200 && row.assertions.length === assertions;
          });
      },
    };
  }
  return Object.freeze({caseId, basename, matchesSource, matchesPrivateVariables, createGate});
})();

const rid03ObservedCases = new Set([
 'registry-installation-rid03-S1-GRANT-ACT','registry-installation-rid03-S1-ROLE-TWIN-ACT','registry-installation-rid03-S1-TARGET-TWIN-ACT','registry-installation-rid03-S1-SUBJECT-TWIN-ACT','registry-installation-rid03-S1-ANONYMOUS-TWIN-ACT',
 'registry-installation-rid03-S2-GRANT-ACT','registry-installation-rid03-S2-ROLE-TWIN-ACT','registry-installation-rid03-S2-TARGET-TWIN-ACT','registry-installation-rid03-S2-SUBJECT-TWIN-ACT','registry-installation-rid03-S2-ANONYMOUS-TWIN-ACT',
]);
function rid03GetObservation(caseId, executions, starts, ends) {
 if (!rid03ObservedCases.has(caseId)) {
  if (starts.length || ends.length) throw new Error('invalid-act-get-observation');
  return null;
 }
 const name=caseId+' :: actual-action-resource-Get';
 const rows=executions.filter(x=>x.item && x.item.name===name);
 if(rows.length!==1 || starts.length!==1 || ends.length!==1) throw new Error('invalid-act-get-observation');
 const ex=rows[0];
 if(!ex.request || ex.request.method!=='GET' || !ex.response || ex.response.code!==200 || ex.requestError ||
    !(ex.assertions||[]).length || ex.assertions.some(x=>x.error||x.skipped)) throw new Error('invalid-act-get-observation');
 const j=ex.response.json(), target=j.target && j.target.resources && j.target.resources.resources;
 const id=/^[A-Za-z0-9_-]{1,128}$/;
 if(!Array.isArray(target)||target.length!==1 || ![j.id,j.delegationId,j.subjectId,j.roleId,j.scopeId,target[0].id].every(x=>typeof x==='string'&&id.test(x)) ||
    !['service_account','system_class'].includes(j.subjectType) || j.scopeType!=='iam.account' || target[0].type!=='registry.registries') throw new Error('invalid-act-get-observation');
 const url=new URL(ex.request.url.toString());
 const mat=Date.parse(j.materializedAt),created=Date.parse(j.createdAt),start=starts[0],end=ends[0];
 if(url.pathname!=='/iam/v1/accessBindings/'+j.id || url.search || url.hash ||
    typeof j.materializedAt!=='string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(j.materializedAt) ||
    typeof j.createdAt!=='string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(j.createdAt) ||
    ![mat,created,start,end].every(Number.isFinite) || mat<created || mat>end || end<start || end-start>5000) throw new Error('invalid-act-get-observation');
 return {version:1,caseId,requestName:name,method:'GET',path:url.pathname,resourceId:j.id,materializedAt:j.materializedAt,createdAt:j.createdAt,
         delegationId:j.delegationId,subjectType:j.subjectType,subjectId:j.subjectId,roleId:j.roleId,scopeType:j.scopeType,scopeId:j.scopeId,
         targetType:target[0].type,targetId:target[0].id,startedAt:new Date(start).toISOString(),completedAt:new Date(end).toISOString()};
}

const rid11KeyListCase = 'registry-installation-rid11-DELETED-CREATOR-S2-ABSENT-NEGATIVE-KEY-REVOKED-C-LIVE';
const rid11KeyListName = rid11KeyListCase + ' :: same-live-C-all-key-pages-empty';
function rid11KeyListObserved(caseId, names, allNames, executions, publicOrigin, variables) {
  if (caseId !== rid11KeyListCase || names.length !== 15 || names[14] !== rid11KeyListName ||
      allNames[674] !== rid11KeyListName) return false;
  const expected = variables.rid11Expected;
  const operator = variables.jwtRIDOperator;
  if (expected?.caseId !== caseId || expected.mode !== 'S2' || expected.creatorAbsent !== false ||
      typeof expected.creatorId !== 'string' || !expected.creatorId || typeof operator !== 'string' || !operator) {
    return false;
  }
  const rows = executions.filter(({item}) => item?.name === rid11KeyListName);
  if (rows.length !== 1) return false;
  const [{cursor, request, response, requestError, assertions}] = rows;
  if (cursor?.position !== 14 || cursor.length !== 15 || cursor.iteration !== 0 ||
      requestError || request?.method !== 'GET' || response?.code !== 200 ||
      !Array.isArray(assertions) || assertions.length !== 2 ||
      assertions.some(check => !check || check.error || check.skipped) ||
      assertions.filter(check => check.assertion === 'status 200').length !== 1) return false;
  try {
    const expectedURL = publicOrigin + '/iam/v1/serviceAccounts/' + encodeURIComponent(expected.creatorId) +
      '/keys?pageSize=2';
    return request.url.toString() === expectedURL && request.headers.get('Authorization') === 'Bearer ' + operator;
  } catch (_) { return false; }
}

async function main() {
  // Await parent admission before ANY early validation/exit or HTTP request.
  let chunks = [], length = 0;
  for await (const chunk of process.stdin) {
    length += chunk.length;
    if (length > 1048576) { fail('bounded-input-exceeded'); return; }
    chunks.push(chunk);
  }
  const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  chunks = null;
  const [collectionPath, packagePath, caPath, certPath, keyPath, caseId] = process.argv.slice(2);
  const basename = collectionPath ? path.basename(collectionPath) : '';
  const srci04Followup = srci04FollowupPolicy.selects(caseId, basename);
  const srci04Refusal = !srci04Followup && caseId === srci04RefusalPolicy.refusalSource.caseId;
  const srci04 = srci04Refusal || srci04Followup;
  const publishedFullPositive = caseId === publishedFullPositivePolicy.caseId;
  if (!collectionPath || !packagePath || !caPath || !certPath || !keyPath ||
      (!srci04 && !publishedFullPositive && !/^registry-installation-rid(?:0[1-9]|1[012])-[A-Z0-9-]+$/.test(caseId || ''))) {
    fail('invalid-static-run-input'); return;
  }
  const stem = srci04 || publishedFullPositive ? null : caseId.match(/^registry-installation-rid\d\d/)[0];
  let expectedBasename = stem + '.postman_collection.json';
  if (srci04Refusal) expectedBasename = srci04RefusalPolicy.refusalSource.basename;
  if (srci04Followup) expectedBasename = srci04FollowupPolicy.followupSource.basename;
  if (publishedFullPositive) expectedBasename = publishedFullPositivePolicy.basename;
  if (!path.isAbsolute(collectionPath) ||
      basename !== expectedBasename ||
      (publishedFullPositive && collectionPath !== path.resolve(__dirname, '../collections/owned', expectedBasename)) ||
      !path.isAbsolute(packagePath) || !path.isAbsolute(caPath) ||
      !path.isAbsolute(certPath) || !path.isAbsolute(keyPath)) {
    fail('invalid-source-paths'); return;
  }
  const beforeTree = toolTree(packagePath);
  const nodeSHA256 = digest(fs.readFileSync(process.execPath));
  const runnerSHA256 = digest(fs.readFileSync(__filename));
  const expected = input.expectedIdentities;
  if (!expected || Object.keys(expected).sort().join(',') !== 'collectionSHA256,nodeSHA256,runnerSHA256,testExecutableSHA256,toolTreeSHA256' ||
      Object.values(expected).some((s) => !/^[a-f0-9]{64}$/.test(s)) ||
      expected.nodeSHA256 !== nodeSHA256 || expected.runnerSHA256 !== runnerSHA256 ||
      expected.toolTreeSHA256 !== beforeTree.sha256 || expected.testExecutableSHA256 !== input.testExecutableSHA256) {
    fail('external-tool-identities-mismatch'); return;
  }
  const packageBytes = fs.readFileSync(path.join(packagePath, 'package.json'));
  const pkg = JSON.parse(packageBytes);
  if (pkg.name !== 'newman' || pkg.version !== '6.2.2') {
    fail('unexpected-newman-version'); return;
  }
  const collectionBytes = fs.readFileSync(collectionPath);
  if (digest(collectionBytes) !== expected.collectionSHA256) { fail('external-collection-identity-mismatch'); return; }
  const collection = JSON.parse(collectionBytes);
  if (srci04Refusal && !srci04RefusalPolicy.matchesRefusalSource({
    caseId, basename, collectionSHA256: expected.collectionSHA256,
    publicOrigin: input.ownRestBaseUrl, collection,
  })) {
    fail('invalid-srci04-refusal-source'); return;
  }
  if (srci04Followup && !srci04FollowupPolicy.matchesSource({
    caseId, basename, collectionSHA256: expected.collectionSHA256,
    publicOrigin: input.ownRestBaseUrl, collection,
  })) {
    fail('invalid-srci04-followup-source'); return;
  }
  if (publishedFullPositive && !publishedFullPositivePolicy.matchesSource(
    expected.collectionSHA256, input.ownRestBaseUrl, collection,
  )) {
    fail('invalid-published-full-positive-source'); return;
  }
  const folders = collection.item.filter((x) => x.name.startsWith(caseId + ' — '));
  if (folders.length !== 1) { fail('case-folder-missing-or-ambiguous'); return; }
  const folder = folders[0];
  const leafItems = [];
  const visit = (items) => items.forEach((x) => {
    if (x.request) leafItems.push(x);
    else visit(x.item || []);
  });
  visit(folder.item || []);
  const names = leafItems.map((x) => x.name);
  const allLeaves = [];
  const allVisit = (items) => items.forEach((x) => {
    if (x.request) allLeaves.push(x); else allVisit(x.item || []);
  });
  allVisit(collection.item || []);
  const allNames = allLeaves.map((x) => x.name);
  if (!names.length || new Set(names).size !== names.length ||
      new Set(allNames).size !== allNames.length) {
    fail('empty-or-ambiguous-declared-request-census'); return;
  }
  let origin, policy;
  try {
    if (srci04) {
      if (!srci04RefusalPolicy.matchesPrivateVariables(input.variables) || input.requestPolicy != null) {
        throw new Error('invalid-srci04-variables');
      }
    } else if (publishedFullPositive) {
      if (!publishedFullPositivePolicy.matchesPrivateVariables(input.variables) || input.requestPolicy !== null) {
        throw new Error('invalid-published-full-positive-variables');
      }
    } else {
      clientSecretNames(stem, caseId, input.variables);
    }
    origin = ownedOrigin(input.ownRestBaseUrl);
    policy = requestPolicy(caseId, input.ownRestBaseUrl, input.requestPolicy, input.variables);
    if (policy.token && !names.includes(policy.token.requestName)) throw new Error('missing-token-leaf');
  } catch (_) { fail('invalid-owned-request-or-secret-policy'); return; }
  const reserved = new Set(['ownRestBaseUrl', 'baseUrl', '__proto__', 'prototype', 'constructor']);
  if (Array.isArray(input.variables) ||
      Object.keys(input.variables).some((key) => reserved.has(key)) ||
      !/^[A-Za-z0-9-]{16,80}$/.test(input.runId || '') ||
      !/^[a-f0-9]{64}$/.test(input.testExecutableSHA256 || '')) {
    fail('invalid-owned-producer-input'); return;
  }
  const variables = Object.entries(input.variables).map(([key,value]) => ({
    key, value: typeof value === 'string' ? value : JSON.stringify(value),
    type: 'text', enabled: true,
  }));
  variables.push({key: 'ownRestBaseUrl', value: origin.origin, enabled: true});
  // The shared generator still emits baseUrl placeholders before its own-front
  // pre-request routing. A distinct sentinel proves requests use the named front.
  variables.push({key: 'baseUrl', value: 'https://unused.invalid', enabled: true});
  const newman = require(packagePath);
  assertCache(beforeTree);
  try { await validatedInputACK(caseId,input.runId); } catch (_) { fail('node-permit-rejected'); return; }
  const options = {
    collection, folder: folder.name,
    environment: {name: 'private-live-rid-input', values: variables},
    reporters: [], insecure: false, sslExtraCaCerts: caPath,
    sslClientCert: certPath, sslClientKey: keyPath,
    ignoreRedirects: true, timeout: 90000, timeoutRequest: 5000,
    timeoutScript: 3000, iterationCount: 1, bail: publishedFullPositive,
  };
  const rid03Starts=[],rid03Ends=[];
  const positiveGate = publishedFullPositive ? publishedFullPositivePolicy.createGate() : null;
  const refusalGate = srci04Refusal ? srci04RefusalPolicy.createRefusalGate() : null;
  const followupGate = srci04Followup ? srci04FollowupPolicy.createGate(caseId, {
    systemAdminRolePrevId: input.variables.systemAdminRolePrevId,
    systemViewerRolePrevId: input.variables.systemViewerRolePrevId,
  }) : null;
  newman.run(options, (error, summary) => {
    try {
      if (!summary || !summary.run) { fail('newman-no-actual-summary'); return; }
      const rid11KeyList = rid11KeyListObserved(
        caseId, names, allNames, summary.run.executions || [], origin.origin, input.variables,
      );
      const observed = new Set(), executions = [];
      let requests = 0, unanswered = 0, assertions = 0, failed = 0, skipped = 0;
      let wrongOrigin = 0, unexpectedItems = 0;
      for (const ex of summary.run.executions || []) {
        const name = ex.item && ex.item.name;
        const known = names.includes(name);
        if (known) observed.add(name); else unexpectedItems++;
        if (ex.request) requests++;
        if (!ex.response || ex.requestError) unanswered++;
        let sameOrigin = false;
        if (ex.request && ex.request.url) {
          const rawURL = ex.request.url.toString();
          if (refusalGate) {
            sameOrigin = srci04RefusalPolicy.matchesRefusalRequest(name, ex.request.method, rawURL);
          } else if (followupGate) {
            sameOrigin = followupGate.matchesExecution(executions.length, name, ex.request.method, rawURL);
          } else if (positiveGate) {
            sameOrigin = positiveGate.matchesExecution(executions.length, name, ex.request.method, rawURL);
          } else {
            sameOrigin = allowedRequest(policy, names, name, ex.request.method, rawURL);
          }
        }
        if (!sameOrigin) wrongOrigin++;
        const results = (ex.assertions || []).map((a, index) => {
          assertions++;
          if (a.error) failed++;
          if (a.skipped) skipped++;
          // Assertion text/error messages can embed an unexpected body or token.
          return {assertion: 'assertion-' + index, skipped: !!a.skipped,
                  ...(a.error ? {error: {name: 'AssertionError',
                                        message: 'withheld; inspect exact reviewed case and step'}} : {})};
        });
        executions.push({
          item: {name: known ? name : '[unexpected-item]'},
          nativeCursor: ex.cursor ? {
            position: ex.cursor.position, length: ex.cursor.length,
            iteration: ex.cursor.iteration,
          } : null,
          sourceLeafIndex: known ? allNames.indexOf(name) : null,
          request: ex.request ? {method: ex.request.method,
                                url: {raw: '[runtime URL withheld]'}} : null,
          response: ex.response ? {code: ex.response.code} : null,
          ...(ex.requestError ? {requestError: {code: 'TRANSPORT_ERROR'}} : {}),
          assertions: results, actualExpectedOrigin: sameOrigin,
        });
      }
      const missing = names.filter((x) => !observed.has(x));
      const failureCount = (summary.run.failures || []).length;
      const stats = summary.run.stats || {};
      const emptyAssertionRequests = executions.filter((x) => !x.assertions.length).length;
      const counts = {declaredRequests: names.length, uniqueRequests: observed.size,
                      requests, unanswered, assertions, failed, skipped, failureCount,
                      wrongOrigin, unexpectedItems, missing, emptyAssertionRequests};
      const ok = (!refusalGate || refusalGate.acceptsResult(counts, executions)) &&
        (!followupGate || followupGate.acceptsResult(counts, executions)) &&
        (!positiveGate || positiveGate.acceptsResult(executions)) &&
        !error && requests > 0 && !unanswered && assertions > 0 &&
        !failed && !skipped && !failureCount && !wrongOrigin && !unexpectedItems &&
        !missing.length && !emptyAssertionRequests &&
        (!stats.requests || (stats.requests.failed || 0) === 0) &&
        (!stats.assertions || (stats.assertions.failed || 0) === 0);
      if (!fs.readFileSync(collectionPath).equals(collectionBytes) ||
          !fs.readFileSync(path.join(packagePath, 'package.json')).equals(packageBytes)) {
        fail('source-or-tool-input-changed-during-run'); return;
      }
      const afterTree = toolTree(packagePath);
      assertCache(afterTree);
      if (afterTree.sha256 !== beforeTree.sha256 || digest(fs.readFileSync(process.execPath)) !== nodeSHA256 ||
          digest(fs.readFileSync(__filename)) !== runnerSHA256) { fail('toolchain-changed-during-run'); return; }
      const actGet=rid03GetObservation(caseId,summary.run.executions||[],rid03Starts,rid03Ends);
      const receipt = {
        ...(actGet ? {rid03ActGet:actGet} : {}),
        ...(ok && rid11KeyList ? {rid11KeyListObserved: true} : {}),
        schemaVersion: 1, ok, caseId, selectedFolder: folder.name,
        producer: {runId: input.runId, testExecutableSHA256: input.testExecutableSHA256},
        collectionSHA256: digest(collectionBytes), newmanVersion: pkg.version,
        newmanPackageSHA256: digest(packageBytes), nodeSHA256, runnerSHA256,
        toolTreeSHA256: beforeTree.sha256,
        toolTree: {algorithm: 'rid-tool-tree-v1', beforeSHA256: beforeTree.sha256, afterSHA256: afterTree.sha256,
                   files: beforeTree.files, bytes: beforeTree.bytes, requireCacheAttested: true},
        caSHA256: digest(fs.readFileSync(caPath)), actualOrigin: origin.origin,
        counts,
        // Preserve only the immutable on-disk definition, never summary.environment.
        collection: JSON.parse(collectionBytes.toString('utf8')),
        run: {stats: {requests: {total: requests, failed: unanswered},
                      assertions: {total: assertions, failed, skipped}},
              executions},
      };
      process.stdout.write(JSON.stringify(receipt) + '\n');
      process.exitCode = ok ? 0 : 1;
    } catch (_) { fail('sanitized-result-processing-failed'); }
  }).on('beforeRequest', (error, args) => {
    let allowed = false;
    try {
      if (!error && args && args.item && args.request && args.request.url) {
        const {item, request} = args;
        const rawURL = request.url.toString();
        if (refusalGate) {
          allowed = refusalGate.admit(item.name, request.method, rawURL);
        } else if (followupGate) {
          allowed = followupGate.admit(item.name, request.method, rawURL);
        } else if (positiveGate) {
          allowed = positiveGate.admit(item.name, request.method, rawURL);
        } else {
          allowed = allowedRequest(policy, names, item.name, request.method, rawURL);
        }
      }
    } catch (_) { /* Never emit an SDK URL/error/header/body. */ }
    if (!allowed) stopBeforeNetwork();
    if(rid03ObservedCases.has(caseId) && args.item.name===caseId+' :: actual-action-resource-Get')rid03Starts.push(Date.now());
  }).on('request', (error,args)=>{
    if (followupGate) followupGate.observe(error, args?.item?.name, args?.response);
    if(rid03ObservedCases.has(caseId) && args && args.item && args.item.name===caseId+' :: actual-action-resource-Get')rid03Ends.push(Date.now());
  });
}
module.exports = {clientSecretNames, ownedOrigin, requestPolicy, allowedRequest, validatePermitFrame, rid03GetObservation, srci04RefusalPolicy, srci04FollowupPolicy, publishedFullPositivePolicy, rid11KeyListObserved};
if (require.main === module) main().catch(() => fail('client-precondition-or-execution-failed'));
