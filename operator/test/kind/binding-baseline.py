#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Compare PostgreSQL P8 receipts with the original 28 and 138 binding populations."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import subprocess
import sys

SPEC = spec_from_file_location("binding_active", Path(__file__).with_name("binding-active.py"))
active = module_from_spec(SPEC)
SPEC.loader.exec_module(active)


def invitation_slots(work):
    plan = active.read(work / "binding-invitations.json")
    run = (work / "binding-run-id").read_text(encoding="ascii").strip()
    required = {str(slot): f"usr{run}{slot:05}" for slot in range(450) if slot % 15}
    active.expect(active.RUN.fullmatch(run) and plan == required, "Invalid invitation cohort")
    return ",".join(f"('{subject}',{slot})" for slot, subject in required.items()), run


def baseline_sql(work):
    slots, run = invitation_slots(work)
    return f"""
        WITH planned(subject,slot) AS (VALUES {slots}), invited AS (
          SELECT p.subject FROM planned p
          JOIN kaname.users u ON u.id=p.subject AND u.invite_status='PENDING'
            AND u.email=format('binding-reg-{run}-%s@kaname.example.test',p.slot)
            AND u.invite_expires_at>statement_timestamp()
          JOIN kaname.memberships m ON m.user_id=p.subject AND m.account_id=u.account_id
            AND m.state='PENDING' AND m.invited_by=u.invited_by
          JOIN kaname.accounts a ON a.id=u.account_id AND a.owner_user_id=u.invited_by
        ), population AS (
          SELECT * FROM kaname.access_bindings WHERE status='ACTIVE'
        ), grants AS (
          SELECT b.id AS binding,b.subject_id AS subject,b.resource_id AS project
          FROM population b JOIN kaname.projects p ON b.resource_id=p.id AND p.name='default'
          JOIN kaname.accounts a ON p.account_id=a.id AND a.owner_user_id=b.subject_id
          JOIN kaname.memberships m ON m.user_id=b.subject_id AND m.account_id=a.id AND m.state='ACTIVE'
          WHERE b.resource_type='project' AND b.role_id='rol'||substr(md5('admin'),1,17)
        ), census AS ({active.PERSONAL_CENSUS}), foreign_projects AS (
          SELECT g.binding,p.id AS project FROM grants g CROSS JOIN kaname.projects p WHERE g.project<>p.id
        ), rejected AS (
          SELECT f.* FROM foreign_projects f
          WHERE (SELECT count(*) FROM kaname.access_binding_target_members m WHERE m.binding_id=f.binding
              AND m.object_type='iam.project' AND m.object_id=f.project AND m.verification_status='REJECTED')=1
            AND (SELECT count(*) FROM kaname.audit_outbox a
              WHERE a.event_type='iam.access_binding.containment_rejected'
              AND a.event_payload->>'binding_id'=f.binding AND a.event_payload->>'object_type'='iam.project'
              AND a.event_payload->>'object_id'=f.project)=1
        )
        SELECT json_build_object('invitations',(SELECT count(DISTINCT subject) FROM invited),
            'total',count(*),'accounts',count(*) FILTER (WHERE resource_type='account'),
            'clusters',count(*) FILTER (WHERE resource_type='cluster'),
            'projects',count(*) FILTER (WHERE resource_type='project'),
            'owners',(SELECT count(*) FROM census WHERE NOT ({active.INVALID_GRANT})),
            'foreign',(SELECT count(*) FROM foreign_projects),'rejected_with_audit',(SELECT count(*) FROM rejected))
        FROM population;
    """


def pass_sql(size):
    # The two fixtures only append bindings. In entry the address verification
    # collection adds more personal grants after the registration collection.
    # Reconstruct each earlier cut from the independent source timestamps.
    active.expect(size in (28, 138), "Unknown original population")
    return f"""
        WITH reports AS (
          SELECT * FROM kaname.binding_reconcile_report WHERE trigger_name='periodic' AND expected={size}
        ), source AS (
          SELECT r.pass_id,b.id FROM reports r JOIN kaname.access_bindings b
            ON b.status='ACTIVE' AND b.created_at<=r.started_at
        ), members AS (
          SELECT c.pass_id,c.binding_id,c.generation,c.observed_generation,c.result,a.outcome,
                 c.generation BETWEEN a.first_generation AND a.generation AS covered,
                 a.completed_at<=r.finished_at AND a.claimed_at>=r.started_at AS timely,
                 lag(c.observed_generation) OVER (PARTITION BY c.binding_id ORDER BY r.started_at) AS previous
          FROM reports r JOIN kaname.binding_reconcile_census c USING(pass_id)
          LEFT JOIN kaname.binding_reconcile_completion a
            ON c.binding_id=a.binding_id AND c.observed_generation=a.generation
        ), checked AS (
          SELECT r.pass_id,r.started_at,r.finished_at,
              r.expected=r.examined AND r.examined=r.converged AND r.witnessed=r.expected
              AND r.deferred=0 AND r.failed=0 AND r.finished_at>r.started_at
              AND r.fingerprint=(SELECT encode(sha256(convert_to(json_agg(id ORDER BY id)::text,'UTF8')),'hex')
                                  FROM source s WHERE s.pass_id=r.pass_id)
              AND (SELECT count(*) FROM source s WHERE s.pass_id=r.pass_id)={size}
              AND (SELECT count(*) FROM members m WHERE m.pass_id=r.pass_id)={size}
              AND (SELECT count(*) FROM source s JOIN members m ON m.binding_id=s.id AND m.pass_id=s.pass_id
                    WHERE s.pass_id=r.pass_id AND m.result='converged' AND m.outcome='converged'
                      AND m.covered AND m.timely AND (m.previous IS NULL OR m.previous<m.generation))={size} AS ok
          FROM reports r
        )
        SELECT json_build_object('passes',count(*),'valid',count(*) FILTER(WHERE ok),
                   'distinct_starts',count(DISTINCT started_at),
                   'overlap',coalesce(bool_or(prior_finish>started_at),false))
        FROM (SELECT *,lag(finished_at) OVER (ORDER BY started_at) AS prior_finish FROM checked) ordered;
    """


def verified(counts, minimum):
    active.expect(all(type(counts[key]) is int and counts[key] >= 0 for key in ("valid", "passes", "distinct_starts"))
                  and counts["valid"] == counts["passes"] == counts["distinct_starts"] and counts["overlap"] is False,
                  "P8 IDs, outcomes, generations or completion receipts disagree with the source")
    return counts if counts["passes"] >= minimum else None


def freeze_original(site, sql, result):
    # Bind the two witnessed P8 passes and the exact benchmark inputs to
    # one PostgreSQL snapshot. Only the aggregate result is printed.
    cohort = active.tooling("cohort")
    _, run = invitation_slots(site.work)
    snapshot = site.query(f"""
        SELECT json_build_object(
          'receipt',({sql.strip().removesuffix(';')}),
          'at_us',(extract(epoch FROM statement_timestamp())*1e6)::bigint,
          'population',{cohort.population_sql()},'invitations',{cohort.invitation_sql(run)},
          'authority',(kaname.authority_binding_epoch_read(ARRAY[]::text[])->>'')::bigint)
    """)
    receipt = verified(snapshot.pop("receipt"), 2)
    active.expect(receipt, "The original P8 census is no longer complete")
    result.update(receipt)
    snapshot.update(run=run, installation=site.uid, revision=os.environ["GITHUB_SHA"], passes=receipt["passes"])
    cohort.check_baseline(snapshot, result, installation=site.uid, revision=os.environ["GITHUB_SHA"],
                          plan=active.read(site.work / "binding-invitations.json"))
    active.write(site.work / "binding-population.json", snapshot)


def check_receipt_controls(site, sql):
    # Inject faults in the read-only CTEs of the same query. The live source,
    # receipts and their retention timestamps stay untouched.
    for key, original, replacement in (
        ("missing source ID", "b.created_at<=r.started_at",
         "b.created_at<=r.started_at AND b.id<>(SELECT min(id) FROM kaname.access_bindings WHERE status='ACTIVE' AND created_at<=r.started_at)"),
        ("missing confirmation", "AND c.observed_generation=a.generation", "AND false"),
        ("uncovered generation", "c.generation BETWEEN a.first_generation", "a.generation+1 BETWEEN a.first_generation"),
    ):
        active.expect(sql.count(original) == 1, "Original check no longer supports its negative control")
        invalid = site.query(sql.replace(original, replacement))
        active.expect(invalid["passes"] > 0 and invalid["valid"] == 0, "P8 accepted " + key)


def run(entry):
    site = active.Installation(require_binding_load=not entry)
    active.expect(site.ready(1), "The original fixture needs a single ready API pod")
    size = 138 if entry else 28
    sql = pass_sql(size)
    result = {"bindings": size}
    if entry:
        result.update(verified(site.query(sql), 1) or {})
        active.expect(result.get("passes"), "No witnessed periodic 138-binding census during registration")
    else:
        fixture = baseline_sql(site.work)
        expected = {"invitations": 420, "total": 28, "accounts": 20, "clusters": 4, "projects": 4}
        first = site.query(fixture)
        active.expect(all(first[k] == v for k, v in expected.items()), "The initial 28-binding fixture changed")
        result.update(active.wait_for("two witnessed 28-binding P8 checks", 780,
                                      lambda: verified(site.query(sql), 2), 5))
        final = site.query(fixture)
        active.expect(final == {**expected, "owners": 4, "foreign": 12, "rejected_with_audit": 12},
                      "Missing personal grant, cross-account denial or audit")
        result.update(final)
        freeze_original(site, sql, result)
    check_receipt_controls(site, sql)
    active.expect(site.ready(1), "The initial topology changed during the P8 check")
    active.write(site.work / f"binding-original-{size}.json", result)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--entry", action="store_true")
    try:
        os.umask(0o077)
        run(parser.parse_args().entry)
    except (active.Failed, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        print("Original binding check failed:", exc if isinstance(exc, active.Failed) else type(exc).__name__,
              file=sys.stderr)
        sys.exit(1)
