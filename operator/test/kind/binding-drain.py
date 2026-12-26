#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Reconcile the fixed AA-11 drain population against PostgreSQL receipts."""

from collections import defaultdict
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time


NS = 1_000_000_000
BUDGET_SECONDS = 1200
BUDGET_NS = BUDGET_SECONDS * NS
SNAPSHOT = "binding-drain-snapshot.json"
BINDING = re.compile(r"acb[a-z0-9]{17}")
PROJECT = re.compile(r"prj[a-z0-9]{17}")
USER = re.compile(r"usr[a-z0-9]{17}")
POD = re.compile(r"kaname-api-[a-z0-9]+-[a-z0-9]+")
UID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
RUN = re.compile(r"[0-9a-f]{12}")
XID = re.compile(r"[0-9]{1,10}")
STATES = {"active", "inactive", "deleted"}
OUTCOMES = {"converged", "deferred"}
OWNER = "rol72122ce96bfec66e2"
ADMIN = "rol21232f297a57a5a74"
# Both built-in roles have the same authored *.* rule. Its account/project
# member shares the emitted tuple coordinate with the separate scope-self rule.
WILDCARD_RULE = "3a9a54c3276716602674c9995c9321bea53a5ae693684842a389a80ecb1c80c4"
# Authored iam.project get rules with and without the rights probe label.
PROJECT_GET_RULE = "09bde0f532742c885d44f7cb9d5ddedaff6c52d0f577175bc41cc5bf671f5aa9"
LABEL_GET_RULE = "541a7f00f33b4ba42c1e23410e3e4dbabec03ff9440a16940d7cc2e181b67072"
MEMBER_STATES = {"ACTIVE", "PENDING_VERIFICATION", "REJECTED"}

# System identifier and database OID identify the store. Timeline, recovery
# state and postmaster start distinguish an uninterrupted primary observation.
DB = """json_build_array(
    (pg_control_system()).system_identifier::text,
    (pg_control_checkpoint()).timeline_id,
    (extract(epoch FROM pg_postmaster_start_time())*1000000000)::bigint,
    (SELECT oid::bigint FROM pg_database WHERE datname=current_database()),
    current_database(),pg_is_in_recovery())"""
SQL_CLOCK = "(extract(epoch FROM statement_timestamp())*1000000000)::bigint"


class DrainRejected(ValueError):
    """A drain invariant failed, with an error safe for CI logs."""


def require(condition, message):
    if not condition:
        raise DrainRejected(message)


def matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def transaction_id(value):
    return matches(XID, value) and 3 <= int(value) < 2**32


def count(value):
    return type(value) is int and 0 <= value < 2**63


def positive(value):
    return count(value) and value > 0


def shape(value, length):
    return type(value) is list and len(value) == length


def fields(value, keys):
    return type(value) is dict and set(value) == set(keys.split())


def clock_ns():
    # Linux boot time is common across both CI processes and includes suspend.
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def clock_identity():
    return [Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip(),
            os.stat("/proc/self/ns/time").st_ino]


def run_id(site):
    run = (site.work / "binding-run-id").read_text(encoding="ascii").strip()
    require(matches(RUN, run), "Invalid drain run marker")
    return run


def check_db(value):
    require(shape(value, 6) and type(value[0]) is str and re.fullmatch(r"[0-9]{1,20}", value[0])
            and int(value[0]) > 0 and all(positive(n) for n in value[1:4])
            and value[4] == "kaname" and value[5] is False, "Invalid drain database identity")


def read_only(site, sql):
    return site.query(f"BEGIN READ ONLY;\n{sql};\nCOMMIT;")


def inventory(site, transition=None):
    # Pending ranges contain each generation, including ones coalesced in a
    # future ACK. Events already deferred may be below the completed counter.
    sources = """
        SELECT binding_id AS id,completed+1 AS first,requested AS last
        FROM kaname.binding_reconcile_work WHERE completed<requested
        UNION ALL
        SELECT binding_id,generation,generation FROM kaname.binding_reconcile_event WHERE NOT reconciled
    """
    if transition is not None:
        seconds, ns = divmod(transition["at_ns"], NS)
        sources += f"""
            UNION ALL
            SELECT b.id,w.requested,w.requested FROM kaname.access_bindings b
            LEFT JOIN kaname.binding_reconcile_work w ON w.binding_id=b.id WHERE b.status='ACTIVE'
            UNION ALL
            SELECT binding_id,first_generation,generation FROM kaname.binding_reconcile_completion
            WHERE completed_at>=to_timestamp({seconds})+interval '1 microsecond'*{ns // 1000}
            UNION ALL
            SELECT id,w.requested,w.requested FROM (
                SELECT binding_id AS id FROM kaname.access_binding_emitted_tuples
                UNION SELECT binding_id FROM kaname.access_binding_target_members
            ) effects LEFT JOIN kaname.binding_reconcile_work w ON w.binding_id=effects.id
            WHERE NOT EXISTS(SELECT FROM kaname.access_bindings b WHERE b.id=effects.id AND b.status='ACTIVE')
        """
        if transition["pairs"]:
            prior = pair_values(transition["pairs"])
            sources += f"UNION ALL SELECT id,generation,generation FROM (VALUES {prior}) frozen(id,generation)"
        deletion = transition.get("deletion")
        if deletion is not None:
            # The old event and the controlled recheck may already be closed
            # when read here. Include both without rewriting the debt sample.
            check_deletion_marker(deletion)
            witnesses = pair_values((deletion["binding"], deletion[key])
                                    for key in ("original_generation", "recheck_generation"))
            sources += f"UNION ALL SELECT id,generation,generation FROM (VALUES {witnesses}) witness(id,generation)"
    result = read_only(site, f"""
        WITH ranges AS ({sources}), ids AS (SELECT DISTINCT id FROM ranges)
        SELECT json_build_object('db',{DB},'at_ns',{SQL_CLOCK},
            'ranges',(SELECT coalesce(json_agg(json_build_array(id,first,last)), '[]'::json) FROM ranges),
            'states',(SELECT coalesce(json_agg(json_build_array(i.id,CASE
                WHEN b.id IS NULL THEN 'deleted' WHEN b.status='ACTIVE' THEN 'active' ELSE 'inactive' END)), '[]'::json)
                FROM ids i LEFT JOIN kaname.access_bindings b ON b.id=i.id),
            'events',(SELECT coalesce(json_agg(json_build_array(e.binding_id,e.event_id,e.generation)), '[]'::json)
                FROM kaname.binding_reconcile_event e JOIN ids i ON i.id=e.binding_id
                WHERE NOT e.reconciled OR EXISTS(SELECT FROM ranges r WHERE r.id=e.binding_id
                    AND e.generation BETWEEN r.first AND r.last)))
    """)
    require(fields(result, "db at_ns ranges states events") and positive(result["at_ns"]),
            "Invalid drain inventory observation")
    check_db(result["db"])
    result["pairs"] = expand_ranges(result.pop("ranges"))
    states = decode_states(result.pop("states"))
    require(set(states) == {binding for binding, _ in result["pairs"]}, "Incomplete drain inventory states")
    result["pairs"] = {(binding, generation): states[binding] for binding, generation in result["pairs"]}
    result["events"] = decode_events(result["events"], result["pairs"])
    return result


def expand_ranges(rows):
    require(type(rows) is list, "Missing drain generation ranges")
    pairs = set()
    for row in rows:
        require(shape(row, 3) and matches(BINDING, row[0]) and positive(row[1]) and positive(row[2])
                and row[1] <= row[2], "Invalid or unassigned drain generation range")
        binding, first, last = row
        pairs.update((binding, generation) for generation in range(first, last + 1))
    return pairs


def decode_states(rows):
    require(type(rows) is list, "Missing drain binding states")
    states = {}
    for row in rows:
        require(shape(row, 2) and matches(BINDING, row[0]) and type(row[1]) is str and row[1] in STATES
                and row[0] not in states, "Invalid or repeated drain binding state")
        states[row[0]] = row[1]
    return states


def decode_events(rows, pairs):
    require(type(rows) is list, "Missing drain event inventory")
    events = {}
    event_ids = set()
    for row in rows:
        require(shape(row, 3) and matches(BINDING, row[0]) and positive(row[1]) and positive(row[2]),
                "Invalid drain event inventory")
        binding, event, generation = row
        pair = binding, generation
        require(pair in pairs and pair not in events and event not in event_ids,
                "Foreign or repeated event in the drain inventory")
        events[pair] = event
        event_ids.add(event)
    return events


def stage_generation(site, replicas):
    resource = site.resource()
    metadata, status = resource["metadata"], resource["status"]
    generation = metadata["generation"]
    counts = (resource["spec"]["replicas"], status.get("desiredReplicas"), status.get("readyReplicas"))
    require(metadata["uid"] == site.uid and positive(generation) and positive(status.get("observedGeneration"))
            and status["observedGeneration"] == generation and all(count(n) and n == replicas for n in counts),
            "The drain installation changed stage")
    return generation


def check_deletion_coordinates(binding, project, reader):
    require(matches(BINDING, binding) and matches(PROJECT, project) and matches(USER, reader),
            "Invalid deleted selector binding, project or reader")


def read_deletion_handoff(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding="utf-8") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid()
                and stat.S_IMODE(metadata.st_mode) == 0o600 and metadata.st_nlink == 1,
                "Selector deletion handoff is not a private regular file")
        data = json.load(stream, object_pairs_hook=unique_object)
    require(fields(data, "binding_id project_id reader_id"), "The selector deletion handoff is incomplete")
    check_deletion_coordinates(data["binding_id"], data["project_id"], data["reader_id"])
    return data


def deletion_coordinate_sql(binding, project, reader):
    check_deletion_coordinates(binding, project, reader)
    # The grant audit survives DELETE and ties the binding to the reader and
    # the role. The probe creates that role and its unique project from the
    # same random suffix in the grantor's account.
    return f"""
        (SELECT count(*) FROM kaname.audit_outbox a
            JOIN kaname.accounts acc ON acc.id=a.tenant_account_id
                AND acc.owner_user_id=a.event_payload->>'actor'
            JOIN kaname.roles r ON r.id=a.event_payload->>'role_id' AND r.account_id=acc.id
            JOIN kaname.projects p ON p.id='{project}' AND p.account_id=acc.id AND p.name='rights-'||substr(r.name,8)
            JOIN kaname.users u ON u.id='{reader}' AND u.id=a.event_payload->>'subject_id'
            WHERE a.event_type='iam.access_binding.granted' AND a.event_payload->>'binding_id'='{binding}'
                AND a.event_payload->>'resource_type'='account' AND a.event_payload->>'resource_id'=acc.id
                AND a.event_payload->>'subject_type'='user' AND r.name ~ '^rights_[0-9a-f]{{12}}$'
                AND p.labels->>'ci-binding-reader'='off')=1
    """


def queue_deleted_binding(site, binding, project, reader):
    coordinate = deletion_coordinate_sql(binding, project, reader)
    # This only requests work on an existing queue row after the API deletion.
    # Keep outstanding work, its lease, and any failed backoff in place.
    result = site.query(f"""
        WITH origin AS MATERIALIZED (
            SELECT e.event_id,e.generation,o.created_at
            FROM kaname.binding_reconcile_event e JOIN kaname.resource_reconcile_outbox o
                ON o.id=e.event_id AND (o.object_type,o.object_id,o.event_type)=
                    ('iam.accessBinding',e.binding_id,'mirror.upsert')
            WHERE e.binding_id='{binding}'
        ), removed AS MATERIALIZED (
            SELECT id,created_at FROM kaname.resource_reconcile_outbox
            WHERE (object_type,object_id,event_type)=('iam.accessBinding','{binding}','mirror.delete')
        ), requested AS (
            UPDATE kaname.binding_reconcile_work w SET requested=w.requested+1,
                queued_at=CASE WHEN w.completed=w.requested THEN statement_timestamp() ELSE w.queued_at END,
                available_at=CASE WHEN w.completed<w.requested THEN w.available_at ELSE statement_timestamp() END
            FROM origin o CROSS JOIN removed d
            WHERE w.binding_id='{binding}' AND o.generation>0 AND w.requested>=o.generation
                AND (SELECT count(*) FROM origin)=1 AND (SELECT count(*) FROM removed)=1
                AND o.created_at<=d.created_at AND {coordinate}
                AND NOT EXISTS(SELECT FROM kaname.access_bindings b WHERE b.id=w.binding_id)
            RETURNING w.binding_id,w.requested,o.event_id,o.generation,o.created_at AS created_upsert,
                d.id AS delete_event,d.created_at AS created_delete
        )
        SELECT json_build_object('db',{DB},'deletion',
            json_build_object('binding',binding_id,'project','{project}','reader','{reader}',
                'original_generation',generation,
                'original_event',event_id,'original_ns',(extract(epoch FROM created_upsert)*1000000000)::bigint,
                'delete_event',delete_event,'delete_ns',(extract(epoch FROM created_delete)*1000000000)::bigint,
                'recheck_generation',requested,'recheck_ns',(extract(epoch FROM clock_timestamp())*1000000000)::bigint))
        FROM requested
    """)
    require(fields(result, "db deletion"), "Missing original/delete event, verified selector coordinate or existing drain work")
    check_db(result["db"])
    deletion = result["deletion"]
    check_deletion_marker(deletion)
    require((deletion["binding"], deletion["project"], deletion["reader"]) == (binding, project, reader),
            "Foreign deleted selector coordinate")
    return result["db"], deletion


def check_deletion_marker(deletion):
    require(fields(deletion, "binding project reader original_event original_generation original_ns delete_event delete_ns "
                    "recheck_generation recheck_ns"), "Missing or invalid deleted drain binding evidence")
    check_deletion_coordinates(deletion["binding"], deletion["project"], deletion["reader"])
    require(all(positive(deletion[key]) for key in ("original_event", "original_generation", "original_ns",
                "delete_event", "delete_ns", "recheck_generation", "recheck_ns"))
            and deletion["original_event"] != deletion["delete_event"]
            and deletion["original_generation"] < deletion["recheck_generation"]
            and deletion["original_ns"] <= deletion["delete_ns"] <= deletion["recheck_ns"],
            "Missing or invalid deleted drain binding evidence")


def before_scale(site, *, deleted_binding, project_id, reader_id):
    """Mark real pre-scale debt and separately identify the deleted fixture's proofs."""
    generation = stage_generation(site, 3)
    db, deletion = queue_deleted_binding(site, deleted_binding, project_id, reader_id)
    marker = inventory(site)
    require(db == marker["db"] and deletion["recheck_ns"] <= marker["at_ns"],
            "Deleted drain binding changed database clocks")
    return {**marker, "installation_generation": generation, "deletion": deletion}


def capture(site, ready_at_ns, pods, before_scale_marker):
    """Freeze the inventory immediately after the first successful Ready=1 check."""
    require(positive(ready_at_ns) and ready_at_ns <= clock_ns(), "Invalid Ready=1 drain clock")
    require(type(pods) is dict and len(pods) == 1 and matches(UID, site.uid), "Invalid Ready=1 drain stage")
    pod, uid = next(iter(pods.items()))
    require(matches(POD, pod) and matches(UID, uid), "Invalid Ready=1 drain pod")
    path = site.work / SNAPSHOT
    require(not path.exists() and not path.is_symlink(), "Drain snapshot already exists")
    deletion = before_scale_marker.get("deletion")
    check_deletion_marker(deletion)
    cut = inventory(site, before_scale_marker)
    require(cut["db"] == before_scale_marker["db"] and cut["at_ns"] >= before_scale_marker["at_ns"],
            "Drain primary or database clock changed during scale-down")
    pairs, events = cut["pairs"], cut["events"]
    require(set(before_scale_marker["pairs"]) <= set(pairs)
            and all(events.get(pair) == event for pair, event in before_scale_marker["events"].items()),
            "A frozen pair or event changed identity during scale-down")
    generation = stage_generation(site, 1)
    require(generation == before_scale_marker["installation_generation"] + 1,
            "The Ready=1 stage did not follow the original three replicas")
    capture_ns = clock_ns()
    document = {
        "run": run_id(site), "installation": site.uid, "pod": [pod, uid], "clock": clock_identity(),
        "installation_generation": generation, "ready_ns": ready_at_ns, "capture_ns": capture_ns,
        "db": cut["db"], "db_at_ns": cut["at_ns"], "deletion": deletion,
        "pairs": [[binding, generation, pairs[binding, generation], (binding, generation) in before_scale_marker["pairs"]]
                  for binding, generation in sorted(pairs)],
        "events": [[binding, event, generation] for (binding, generation), event in sorted(events.items())],
    }
    validate_snapshot(document)
    # Atomic publication with no replacement of a previous stage's snapshot.
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf8", dir=site.work) as stream:
        json.dump(document, stream, sort_keys=True)
        stream.flush()
        try:
            os.link(stream.name, path)
        except FileExistsError:
            raise DrainRejected("Drain snapshot already exists") from None


def validate_snapshot(data):
    require(fields(data, "run installation installation_generation pod clock ready_ns capture_ns db db_at_ns pairs events deletion")
            and positive(data["installation_generation"]) and matches(RUN, data["run"]) and matches(UID, data["installation"])
            and shape(data["pod"], 2) and matches(POD, data["pod"][0]) and matches(UID, data["pod"][1])
            and shape(data["clock"], 2) and matches(UID, data["clock"][0]) and positive(data["clock"][1])
            and positive(data["ready_ns"]) and positive(data["capture_ns"]) and positive(data["db_at_ns"])
            and 0 <= data["capture_ns"] - data["ready_ns"] <= BUDGET_NS,
            "Invalid drain snapshot identity or clock")
    check_db(data["db"])
    require(type(data["pairs"]) is list and data["pairs"], "Missing drain pairs")
    pairs = {}
    for row in data["pairs"]:
        require(shape(row, 4) and matches(BINDING, row[0]) and positive(row[1]) and type(row[2]) is str
                and row[2] in STATES and type(row[3]) is bool, "Invalid drain pair")
        binding, generation, state, transition = row
        require((binding, generation) not in pairs, "Repeated drain pair")
        pairs[binding, generation] = (state, transition)
    events = decode_events(data["events"], pairs)
    deletion = data["deletion"]
    if deletion is not None:
        check_deletion_marker(deletion)
        binding = deletion["binding"]
        original = binding, deletion["original_generation"]
        recheck = binding, deletion["recheck_generation"]
        require(deletion["recheck_ns"] <= data["db_at_ns"] and events.get(original) == deletion["original_event"]
                and deletion["delete_event"] not in events.values() and recheck not in events
                and all(pairs.get(pair, (None,))[0] == "deleted" for pair in (original, recheck)),
                "Deleted drain binding changed a frozen generation or event")
    return pairs, events


def unique_object(items):
    obj = dict(items)
    require(len(obj) == len(items), "Repeated drain snapshot field")
    return obj


def load_snapshot(site):
    path = site.work / SNAPSHOT
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding="utf8") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o600
                and metadata.st_uid == os.getuid(), "Drain snapshot is not a private regular file")
        data = json.load(stream, object_pairs_hook=unique_object)
    pairs, events = validate_snapshot(data)
    check_deletion_marker(data["deletion"])
    require(data["run"] == run_id(site) and data["installation"] == site.uid
            and data["clock"] == clock_identity() and data["capture_ns"] <= clock_ns(),
            "Drain snapshot does not belong to this CI run and clock")
    return data, pairs, events


def verify_stage(site, snapshot):
    pod, uid = snapshot["pod"]
    require(site.uid == snapshot["installation"] and site.ready(1) == {pod: uid}
            and stage_generation(site, 1) == snapshot["installation_generation"],
            "The original Ready=1 drain stage was replaced")


def pair_values(pairs):
    return ",".join(f"('{binding}',{generation:d}::bigint)" for binding, generation in sorted(pairs))


def projection_sql():
    # Read the Kind grant fixtures from authored binding/role state and the
    # catalog. Derive the target and relation sets before reading the verdict
    # projections, member lineage, emitted tuples, and receipts.
    return f"""
        bindings AS (
            SELECT i.id,b.status,b.role_id,b.resource_type,b.resource_id,b.subject_type,
                b.granted_relation,b.target,b.expires_at,b.revoked_at,r.live,
                b.subject_type||':'||b.subject_id||
                    CASE b.subject_type WHEN 'group' THEN '#member' ELSE '' END AS subject,
                CASE
                    WHEN b.role_id='{OWNER}' AND b.resource_type='account' AND b.subject_type='user'
                        AND b.deletion_protection AND a.owner_user_id=b.subject_id THEN
                            CASE WHEN b.granted_by_user_id='system' AND a.name='system'
                                AND a.created_at=b.created_at THEN 'seed_owner' ELSE 'owner' END
                    WHEN b.role_id='{ADMIN}' AND b.resource_type='project' AND b.subject_type='user'
                        AND p.name='default' AND a.name LIKE 'personal-cloud-%' AND a.owner_user_id=b.subject_id THEN 'admin'
                    WHEN b.role_id='{ADMIN}' AND b.resource_type IN ('account','project')
                        AND b.subject_type='user' THEN 'wildcard'
                    WHEN b.role_id IS NULL AND b.resource_type='cluster' THEN 'direct'
                    WHEN r.name ~ '^rights_[0-9a-f]{{12}}$' THEN 'unmatched'
                    WHEN b.resource_type='account' AND b.subject_type='user'
                        AND r.rules='[{{"module":"iam","resources":["project"],"verbs":["get"]}}]'::jsonb
                        AND b.target ? 'resources' THEN 'project_get'
                    WHEN r.live IS FALSE OR (r.rules='[]'::jsonb AND r.permissions='[]'::jsonb) THEN 'empty'
                END AS fixture,
                b.target='{{"allInScope":true}}'::jsonb AND b.expires_at IS NULL AND r.live
                    AND r.rules='[{{"module":"*","resources":["*"],"verbs":["*"]}}]'::jsonb AS whole_scope,
                control.id AS control_project,
                b.resource_type='account' AND r.account_id=b.resource_id AND b.subject_type='user'
                    AND b.expires_at IS NULL AND r.live AND control.account_id=b.resource_id
                    AND control.labels->>'ci-binding-reader'='off'
                    AND r.rules='[{{"module":"iam","resources":["project"],"verbs":["get"],
                                   "match_labels":{{"ci-binding-reader":"on"}}}}]'::jsonb AS label_off
            FROM inventory i LEFT JOIN kaname.access_bindings b ON b.id=i.id
            LEFT JOIN kaname.roles r ON r.id=b.role_id
            LEFT JOIN kaname.projects p ON b.resource_type='project' AND p.id=b.resource_id
            LEFT JOIN kaname.accounts a ON a.id=CASE WHEN b.resource_type='account' THEN b.resource_id ELSE p.account_id END
            LEFT JOIN kaname.projects control ON r.name ~ '^rights_[0-9a-f]{{12}}$'
                AND control.id=b.target->'resources'->0->>'id'
                AND b.target->'resources'=jsonb_build_array(jsonb_build_object('type','iam.project','id',control.id))
        ),
        wildcard_types(dotted) AS (
            -- Materializable wildcard types for the built-in Kind catalog.
            SELECT unnest(ARRAY['iam.account','iam.project','iam.user','iam.group','iam.serviceAccount',
                'iam.role','iam.accessBinding','compute.guestAccessKey','compute.instance','compute.placementGroup',
                'loadbalancer.listeners','loadbalancer.networkLoadBalancers','loadbalancer.targetGroups',
                'registry.registries','registry.repositories','storage.images','storage.snapshots','storage.volumes',
                'vpc.address','vpc.cidrGroup','vpc.gateway','vpc.network','vpc.networkInterface','vpc.routeTable',
                'vpc.securityGroup','vpc.subnet'])
        ),
        object_scopes(object_type,object_id,account_id,project_id) AS (
            SELECT 'iam.account',id,id,NULL::text FROM kaname.accounts
            UNION ALL SELECT 'iam.project',id,account_id,id FROM kaname.projects
            UNION ALL SELECT 'iam.user',u.id,m.account_id,NULL FROM kaname.users u
                JOIN kaname.memberships m ON m.user_id=u.id
            UNION ALL SELECT 'iam.group',id,account_id,NULL FROM kaname.groups
            UNION ALL SELECT 'iam.serviceAccount',id,account_id,NULL FROM kaname.service_accounts
            UNION ALL SELECT 'iam.role',r.id,coalesce(r.account_id,p.account_id),r.project_id
                FROM kaname.roles r LEFT JOIN kaname.projects p ON p.id=r.project_id
            UNION ALL SELECT 'iam.accessBinding',b.id,
                CASE WHEN b.resource_type='account' THEN b.resource_id ELSE p.account_id END,
                CASE WHEN b.resource_type='project' THEN b.resource_id END
                FROM kaname.access_bindings b LEFT JOIN kaname.projects p ON b.resource_type='project' AND p.id=b.resource_id
            -- The mirror is the source only for the materializable non-IAM types of this Kind profile.
            UNION ALL SELECT m.object_type,m.object_id,coalesce(nullif(m.parent_account_id,''),p.account_id),m.parent_project_id
                FROM kaname.resource_mirror m LEFT JOIN kaname.projects p ON p.id=m.parent_project_id
                WHERE m.object_type NOT LIKE 'iam.%'
        ),
        per_object_verbs AS (
            SELECT r.dotted,v.verb FROM kaname.catalog_resource r
                JOIN kaname.catalog_verb v USING (module,resource)
            WHERE r.live AND v.live AND v.per_object
        ),
        common_verbs AS (
            SELECT verb FROM per_object_verbs GROUP BY verb
            HAVING count(*)=(SELECT count(DISTINCT dotted) FROM per_object_verbs)
        ),
        wildcard_verbs AS (
            SELECT r.dotted,
                ARRAY(SELECT v.verb FROM per_object_verbs v WHERE v.dotted=r.dotted
                    ORDER BY v.verb COLLATE "C") AS object_verbs
            FROM kaname.catalog_resource r JOIN wildcard_types t USING (dotted) WHERE r.live
        ),
        wildcard_relations AS (
            SELECT v.dotted,
                ARRAY(SELECT 'v_'||verb FROM unnest(v.object_verbs) AS action(verb))
                || ARRAY[CASE
                    WHEN EXISTS(SELECT FROM unnest(tier.verbs) AS action(verb) WHERE verb='delete') THEN 'admin'
                    WHEN EXISTS(SELECT FROM unnest(tier.verbs) AS action(verb) WHERE verb NOT IN
                       ('get','list','view','watch','describe','read','gettargetstates','listoperations')) THEN 'editor'
                    ELSE 'viewer' END] AS relations
            FROM wildcard_verbs v CROSS JOIN LATERAL (
                SELECT CASE WHEN cardinality(v.object_verbs)>0 THEN v.object_verbs
                    ELSE ARRAY(SELECT verb FROM common_verbs) END AS verbs
            ) tier
        ),
        expected_rules AS (
            SELECT DISTINCT b.role_id,
                CASE WHEN b.fixture='unmatched' THEN 'labels' ELSE 'anchor' END AS arm,
                CASE WHEN b.fixture='unmatched' THEN '{{"ci-binding-reader":"on"}}'::jsonb ELSE '{{}}'::jsonb END AS labels,
                CASE b.fixture WHEN 'unmatched' THEN '{LABEL_GET_RULE}'
                    WHEN 'project_get' THEN '{PROJECT_GET_RULE}' ELSE '{WILDCARD_RULE}' END AS rule_fp
            FROM bindings b WHERE b.status='ACTIVE' AND b.fixture IN ('owner','seed_owner','admin','wildcard','unmatched','project_get')
        ),
        expected_role_types AS (
            SELECT e.role_id,v.dotted,CASE WHEN e.rule_fp='{WILDCARD_RULE}' THEN v.object_verbs
                ELSE ARRAY(SELECT verb FROM unnest(v.object_verbs) AS action(verb) WHERE verb='get') END AS verbs
            FROM expected_rules e CROSS JOIN wildcard_verbs v
            WHERE e.rule_fp='{WILDCARD_RULE}' OR v.dotted='iam.project'
        ),
        role_checks AS (
            SELECT e.role_id,
                (SELECT count(*) FROM kaname.role_rule_selectors s WHERE s.role_id=e.role_id)=1
                AND EXISTS(SELECT FROM kaname.role_rule_selectors s WHERE s.role_id=e.role_id
                    AND s.rule_fp=e.rule_fp AND s.arm=e.arm AND s.match_labels=e.labels
                    AND NOT s.created_by_subject AND s.container_type IS NULL
                    AND ARRAY(SELECT typ FROM unnest(s.object_types) AS selected(typ) ORDER BY typ COLLATE "C")
                        =ARRAY(SELECT t.dotted FROM expected_role_types t WHERE t.role_id=e.role_id ORDER BY t.dotted COLLATE "C")
                    AND s.verbs_by_type=(SELECT coalesce(jsonb_object_agg(t.dotted,t.verbs),'{{}}'::jsonb)
                        FROM expected_role_types t WHERE t.role_id=e.role_id AND cardinality(t.verbs)>0))
                AND NOT EXISTS(
                    (SELECT v.object_type,v.verb FROM kaname.role_verb v WHERE v.role_id=e.role_id
                    EXCEPT SELECT t.dotted,unnest(t.verbs) FROM expected_role_types t WHERE t.role_id=e.role_id)
                    UNION ALL
                    (SELECT t.dotted,unnest(t.verbs) FROM expected_role_types t WHERE t.role_id=e.role_id
                    EXCEPT SELECT v.object_type,v.verb FROM kaname.role_verb v WHERE v.role_id=e.role_id)
                ) AS exact
            FROM expected_rules e
        ),
        expected_content AS (
            SELECT b.id,o.object_type,o.object_id,r.relations
            FROM bindings b JOIN object_scopes o
                ON CASE b.resource_type WHEN 'account' THEN o.account_id ELSE o.project_id END=b.resource_id
            JOIN wildcard_relations r ON r.dotted=o.object_type
            WHERE b.status='ACTIVE' AND b.fixture IN ('owner','seed_owner','admin','wildcard') AND b.whole_scope
            UNION ALL
            SELECT b.id,'iam.project',p.id,
                ARRAY['viewer'] || ARRAY(SELECT 'v_'||verb FROM per_object_verbs WHERE dotted='iam.project' AND verb='get')
            FROM bindings b JOIN kaname.projects p ON p.account_id=b.resource_id
                AND b.target->'resources' @> jsonb_build_array(jsonb_build_object('type','iam.project','id',p.id))
            WHERE b.status='ACTIVE' AND b.fixture='project_get'
        ),
        withdrawn_facts AS (
            SELECT id,'project' AS object_type,control_project AS object_id,action.relation,subject
                FROM bindings CROSS JOIN (VALUES ('viewer'),('v_get')) AS action(relation) WHERE fixture='unmatched'
            UNION ALL
            SELECT id,resource_type,resource_id,CASE fixture WHEN 'seed_owner' THEN 'owner' ELSE fixture END,subject
                FROM bindings WHERE fixture IN ('owner','seed_owner','admin') AND status<>'ACTIVE'
        ),
        projection AS (
            SELECT b.id,json_build_object('role',b.role_id,'scope_type',b.resource_type,'scope',b.resource_id,
                'fixture',b.fixture,'direct_relation',b.granted_relation,
                'fixture_valid',coalesce(b.expires_at IS NULL AND b.revoked_at IS NULL AND CASE
                    WHEN b.fixture='direct' THEN b.target='{{"allInScope":true}}'::jsonb
                        AND b.granted_relation<>'' AND EXISTS(SELECT FROM kaname.clusters c WHERE c.id=b.resource_id)
                    WHEN b.fixture='unmatched' THEN b.label_off AND r.exact
                    WHEN b.fixture='project_get' THEN b.live AND jsonb_typeof(b.target->'resources')='array' AND r.exact
                    WHEN b.fixture='empty' THEN true
                    WHEN b.fixture IN ('owner','seed_owner','admin','wildcard') THEN b.whole_scope AND r.exact END,false),
                'subject',b.subject,
                'subjects',ARRAY(SELECT s.subject_type||':'||s.subject_id||CASE s.subject_type
                    WHEN 'group' THEN '#member' ELSE '' END FROM kaname.access_binding_subjects s WHERE s.binding_id=b.id
                    AND (s.resource_type,s.resource_id)=(b.resource_type,b.resource_id)),
                'content',coalesce((SELECT json_agg(json_build_array(c.object_type,c.object_id,c.relations))
                    FROM expected_content c WHERE c.id=b.id),'[]'::json),
                'tuples',coalesce((SELECT json_agg(json_build_array(t.fga_user,t.relation,t.object,t.source,
                    t.member_object_type,t.member_object_id)) FROM kaname.access_binding_emitted_tuples t
                    WHERE t.binding_id=b.id),'[]'::json),
                'members',coalesce((SELECT json_agg(json_build_array(m.role_id,m.rule_fp,m.object_type,m.object_id,
                    m.verification_status)) FROM kaname.access_binding_target_members m WHERE m.binding_id=b.id),'[]'::json),
                -- Folded facts do not carry a binding ID. Check its known claims
                -- here; independent facts without holder lineage cannot be attributed.
                'fact_mismatches',
                    (SELECT count(*) FROM kaname.access_binding_emitted_tuples t
                        WHERE b.status='ACTIVE' AND b.fixture IS NOT NULL AND t.binding_id=b.id
                        -- Ordinary v_* relations drive the role/selector verdict and are not folded into facts.
                        AND left(t.relation,2)<>'v_'
                        AND NOT EXISTS(SELECT FROM kaname.relation_fact f WHERE
                            (f.object_type,f.object_id,f.relation,f.subject)=
                            (split_part(t.object,':',1),substring(t.object FROM position(':' IN t.object)+1),t.relation,t.fga_user)
                            AND f.condition_name='' AND f.condition_params='{{}}'::jsonb))
                    + (SELECT count(*) FROM bindings seed WHERE seed.id=b.id AND seed.status='ACTIVE'
                        AND seed.fixture='seed_owner' AND NOT EXISTS(SELECT FROM kaname.relation_fact f WHERE
                            (f.object_type,f.object_id,f.relation,f.subject)=
                            ('iam_access_binding',seed.id,'account','account:'||seed.resource_id)
                            AND f.condition_name='' AND f.condition_params='{{}}'::jsonb))
                    + (SELECT count(*) FROM withdrawn_facts c WHERE c.id=b.id AND
                        (SELECT f.condition_name FROM kaname.relation_fact f WHERE
                          (f.object_type,f.object_id,f.relation,f.subject)=(c.object_type,c.object_id,c.relation,c.subject))
                        IS DISTINCT FROM CASE
                            -- Native account ownership remains a separate structural source.
                            WHEN (c.relation='owner' AND EXISTS(SELECT FROM kaname.accounts a
                                WHERE a.id=c.object_id AND 'user:'||a.owner_user_id=c.subject))
                            OR (left(c.relation,2)<>'v_' AND EXISTS(SELECT FROM kaname.access_binding_emitted_tuples t
                                JOIN kaname.access_bindings live ON live.id=t.binding_id AND live.status='ACTIVE'
                                    AND (live.expires_at IS NULL OR live.expires_at>statement_timestamp())
                                WHERE t.binding_id<>b.id AND (t.object,t.relation,t.fga_user)=
                                    (c.object_type||':'||c.object_id,c.relation,c.subject))) THEN '' END)
            ) AS evidence FROM bindings b LEFT JOIN role_checks r ON r.role_id=b.role_id
        )
    """


def deletion_observation_sql(deletion):
    check_deletion_marker(deletion)
    binding, delete_event = deletion["binding"], deletion["delete_event"]
    project, reader = deletion["project"], deletion["reader"]
    coordinate = deletion_coordinate_sql(binding, project, reader)
    return f"""
        'deletion',json_build_object(
            'coordinate_valid',{coordinate},
            -- A folded fact has no binding ID. On this synthetic project a
            -- direct fact for the verified reader invalidates the Deny proof.
            'reader_fact',EXISTS(SELECT FROM kaname.relation_fact f
                WHERE (f.object_type,f.object_id,f.subject)=('project','{project}','user:{reader}')),
            'outbox',(SELECT coalesce(json_agg(json_build_array(o.object_type,o.object_id,o.event_type,o.id,
                (extract(epoch FROM o.created_at)*1000000000)::bigint,
                (extract(epoch FROM o.sent_at)*1000000000)::bigint)),'[]'::json)
                FROM kaname.resource_reconcile_outbox o
                WHERE (o.object_type,o.object_id)=('iam.accessBinding','{binding}')
                    OR o.id IN ({deletion['original_event']:d},{delete_event:d})),
            'delete_attempt',EXISTS(SELECT FROM kaname.resource_reconcile_attempt a WHERE a.event_id={delete_event:d}),
            'residue',
                EXISTS(SELECT FROM kaname.access_binding_subjects s WHERE s.binding_id='{binding}')
                OR EXISTS(SELECT FROM kaname.access_binding_target_members m
                    WHERE (m.object_type,m.object_id)=('iam.accessBinding','{binding}'))
                OR EXISTS(SELECT FROM kaname.access_binding_emitted_tuples t
                    WHERE (t.member_object_type,t.member_object_id)=('iam.accessBinding','{binding}')
                       OR t.object='iam_access_binding:{binding}')
                OR EXISTS(SELECT FROM kaname.relation_fact f
                    WHERE (f.object_type,f.object_id)=('iam_access_binding','{binding}')
                       OR f.subject='iam_access_binding:{binding}')
                OR EXISTS(SELECT FROM kaname.resource_mirror m
                    WHERE (m.object_type,m.object_id)=('iam.accessBinding','{binding}'))
                OR EXISTS(SELECT FROM kaname.resource_parent_edge e
                    WHERE (e.object_type,e.object_id)=('iam_access_binding','{binding}')
                       OR (e.parent_type,e.parent_id)=('iam_access_binding','{binding}'))),
    """


def observe(site, pairs, events, deletion=None):
    # The same ACK transaction writes the completion and observation and
    # flips event.reconciled. xmin equality binds these independently read
    # rows to that transaction on this fresh, uninterrupted PostgreSQL store.
    event_ids = set(events.values())
    observation_fields = ""
    if deletion is not None:
        observation_fields = deletion_observation_sql(deletion)
        # A mirror.delete is object work only. Reject any binding generation
        # using its event ID, even when that generation is outside the cut.
        event_ids.add(deletion["delete_event"])
    ids = ",".join(str(event) for event in sorted(event_ids))
    other_events = f"OR e.event_id IN ({ids})" if ids else ""
    return read_only(site, f"""
        WITH frozen(id,generation) AS (VALUES {pair_values(pairs)}),
        inventory AS (SELECT id,min(generation) AS generation FROM frozen GROUP BY id),
        receipts AS (
            SELECT r.*,r.xmin AS tx FROM kaname.binding_reconcile_completion r
            JOIN inventory i ON i.id=r.binding_id AND r.generation>=i.generation
        ),{projection_sql()}
        SELECT json_build_object('db',{DB},'at_ns',(extract(epoch FROM clock_timestamp())*1000000000)::bigint,
            {observation_fields}
            'work',(SELECT json_agg(json_build_array(i.id,w.requested,w.completed,w.failures,w.pass_result,
                CASE WHEN b.id IS NULL THEN 'deleted' WHEN b.status='ACTIVE' THEN 'active' ELSE 'inactive' END))
                FROM inventory i LEFT JOIN kaname.binding_reconcile_work w ON w.binding_id=i.id
                LEFT JOIN kaname.access_bindings b ON b.id=i.id),
            'projection',(SELECT json_agg(json_build_array(id,evidence)) FROM projection),
            'catalog',(SELECT json_object_agg(dotted,object_type) FROM kaname.catalog_resource WHERE live),
            'events',(SELECT coalesce(json_agg(json_build_array(e.binding_id,e.event_id,e.generation,
                e.reconciled,e.xmin::text)), '[]'::json) FROM kaname.binding_reconcile_event e
                WHERE EXISTS(SELECT FROM frozen f WHERE f.id=e.binding_id AND f.generation=e.generation) {other_events}),
            'orphan_observations',(SELECT count(*) FROM kaname.binding_reconcile_observation o
                JOIN frozen f ON f.id=o.binding_id AND f.generation=o.generation
                WHERE o.outcome<>'failed' AND NOT EXISTS(SELECT FROM receipts r WHERE r.binding_id=o.binding_id
                    AND r.generation=o.generation AND r.outcome=o.outcome AND r.worker=o.worker
                    AND r.claimed_at=o.claimed_at AND r.tx=o.xmin)),
            'receipts',(SELECT coalesce(json_agg(json_build_array(r.binding_id,r.first_generation,r.generation,
                r.outcome,r.worker,(extract(epoch FROM r.claimed_at)*1000000000)::bigint,
                (extract(epoch FROM r.completed_at)*1000000000)::bigint,r.tx::text,
                (SELECT count(*) FROM kaname.binding_reconcile_observation o
                    WHERE o.binding_id=r.binding_id AND o.generation=r.generation AND o.outcome<>'failed'),
                (SELECT count(*) FROM kaname.binding_reconcile_observation o
                    WHERE o.binding_id=r.binding_id AND o.generation=r.generation AND o.outcome=r.outcome
                      AND o.worker=r.worker AND o.claimed_at=r.claimed_at AND o.xmin=r.tx))), '[]'::json)
                FROM receipts r))
    """)


def projection_keys(rows, size, empty_tail=0):
    require(type(rows) is list, "Missing drain projection rows")
    keys = set()
    for row in rows:
        require(shape(row, size) and all(type(value) is str for value in row)
                and all(row[:size-empty_tail]), "Invalid drain projection coordinate")
        key = tuple(row)
        require(key not in keys, "Repeated drain projection coordinate")
        keys.add(key)
    return keys


def projection_matches(binding, state, evidence, catalog):
    require(fields(evidence, "role scope_type scope fixture fixture_valid direct_relation subject subjects content tuples members "
                    "fact_mismatches")
            and type(evidence["fixture_valid"]) is bool and count(evidence["fact_mismatches"])
            and type(evidence["content"]) is list and type(evidence["subjects"]) is list
            and all(type(s) is str and s for s in evidence["subjects"]), "Invalid drain projection observation")
    tuples = projection_keys(evidence["tuples"], 6, empty_tail=2)
    members = projection_keys(evidence["members"], 5)
    if state != "active":
        return not (members or tuples or evidence["fact_mismatches"])

    scope_type, scope_id, role = evidence["scope_type"], evidence["scope"], evidence["role"]
    subject = evidence["subject"]
    require(type(scope_type) is str and scope_type and type(scope_id) is str and type(subject) is str and subject
            and (role is None or type(role) is str), "Missing drain projection binding scope")
    scope = f"{scope_type}:{scope_id}"
    hierarchy = scope, scope_type, f"iam_access_binding:{binding}", "binding", "", ""
    subjects = set(evidence["subjects"] or [subject])
    active_coordinates = {(typ, ident) for _, _, typ, ident, status in members if status == "ACTIVE"}
    for member_role, _, _, _, status in members:
        if member_role != role or status not in MEMBER_STATES:
            return False
    for row in tuples:
        grantee, _, target, source, member_type, member_id = row
        if source == "binding":
            if member_type or member_id or (grantee not in subjects and row != hierarchy):
                return False
        elif (source != "member" or grantee not in subjects or (member_type, member_id) not in active_coordinates
              or member_type not in catalog or target != f"{catalog[member_type]}:{member_id}"):
            return False

    fixture = evidence["fixture"]
    if (fixture is None or not evidence["fixture_valid"] or evidence["fact_mismatches"]
            or evidence["subjects"] != [subject]):
        # This oracle covers the known Kind grant shapes. An unclassified
        # active binding cannot establish its final permissions.
        return False
    require(type(fixture) is str and fixture in {"owner", "seed_owner", "admin", "wildcard", "unmatched", "project_get",
                                                  "direct", "empty"}, "Unknown drain projection fixture")
    if fixture in {"unmatched", "empty"}:
        return tuples == {hierarchy} and not members and not evidence["content"]
    if fixture == "direct":
        relation = evidence["direct_relation"]
        require(type(relation) is str and relation, "Invalid drain direct relation")
        return tuples == {(subject, relation, scope, "binding", "", "")} and not members and not evidence["content"]

    expected_tuples = {hierarchy}
    if fixture in {"owner", "seed_owner", "admin"}:
        expected_tuples.add((subject, "owner" if fixture == "seed_owner" else fixture, scope, "binding", "", ""))
    # The original system-account seed put the hierarchy in the fact store only.
    if fixture == "seed_owner":
        expected_tuples.remove(hierarchy)
    rule = PROJECT_GET_RULE if fixture == "project_get" else WILDCARD_RULE
    expected_members = set()
    expected_coordinates = set()
    for row in evidence["content"]:
        require(shape(row, 3) and all(type(s) is str and s for s in row[:2]) and row[0] in catalog
                and type(row[2]) is list and row[2] and all(type(rel) is str and rel for rel in row[2])
                and len(set(row[2])) == len(row[2]), "Invalid drain projection content")
        dotted, object_id, relations = row
        coordinate = dotted, object_id
        require(coordinate not in expected_coordinates, "Repeated drain projection content")
        expected_coordinates.add(coordinate)
        expected_members.add((role, rule, dotted, object_id, "ACTIVE"))
        target = f"{catalog[dotted]}:{object_id}"
        expected_tuples.update((subject, relation, target, "member", dotted, object_id) for relation in relations)
    if fixture != "project_get":
        anchor = "iam." + scope_type, scope_id
        if anchor not in expected_coordinates:
            return False
        expected_members.add((role, "scope_self", *anchor, "ACTIVE"))
    # Rejected wildcard candidates retain no grant. Every ACTIVE member and
    # every emitted relation must have the exact coordinate and source above.
    ordinary_members = {row for row in members if row[4] != "REJECTED"
                        or row[1] != WILDCARD_RULE or row[2:4] in expected_coordinates}
    return tuples == expected_tuples and ordinary_members == expected_members


def deletion_ready(deletion, observed, at_ns):
    require(fields(observed, "outbox delete_attempt residue coordinate_valid reader_fact") and type(observed["outbox"]) is list
            and all(type(observed[key]) is bool for key in ("delete_attempt", "residue", "coordinate_valid", "reader_fact")),
            "Missing delete outbox observation")
    require(observed["coordinate_valid"], "Deleted selector binding, project and reader do not match the grant audit")
    expected = {
        "mirror.upsert": (deletion["original_event"], deletion["original_ns"]),
        "mirror.delete": (deletion["delete_event"], deletion["delete_ns"]),
    }
    sent = {}
    for row in observed["outbox"]:
        require(shape(row, 6) and row[:2] == ["iam.accessBinding", deletion["binding"]] and type(row[2]) is str
                and row[2] in expected and row[2] not in sent and positive(row[3]) and positive(row[4])
                and tuple(row[3:5]) == expected[row[2]]
                and (row[5] is None or positive(row[5]) and row[4] <= row[5] <= at_ns),
                "Foreign, repeated or replaced delete outbox event")
        sent[row[2]] = row[5]
    require(set(sent) == set(expected), "A frozen delete outbox event disappeared")
    return all(value is not None for value in sent.values()) and not observed["delete_attempt"]


def check_observation(snapshot, pairs, frozen_events, observation):
    deletion = snapshot.get("deletion")
    keys = "db at_ns work events receipts orphan_observations projection catalog"
    if deletion is not None:
        keys += " deletion"
    require(fields(observation, keys) and positive(observation["at_ns"]),
            "Missing drain SQL observation")
    check_db(observation["db"])
    require(observation["db"] == snapshot["db"] and observation["at_ns"] >= snapshot["db_at_ns"],
            "Drain primary or database clock changed after Ready=1")
    require(all(type(observation[key]) is list for key in ("work", "events", "receipts", "projection")),
            "Missing drain observation rows")
    require(count(observation["orphan_observations"]) and observation["orphan_observations"] == 0,
            "A drain ACK observation has no matching receipt")
    bindings = {binding for binding, _ in pairs}
    work = {}
    for row in observation["work"]:
        require(shape(row, 6) and matches(BINDING, row[0]) and row[0] in bindings and row[0] not in work
                and positive(row[1]) and count(row[2]) and row[2] <= row[1] and count(row[3])
                and (row[4] is None or type(row[4]) is str and row[4] in OUTCOMES | {"failed"})
                and type(row[5]) is str and row[5] in STATES,
                "Missing, repeated or invalid drain work row")
        work[row[0]] = row[1:]
    require(set(work) == bindings, "Incomplete drain work observation")

    catalog = observation["catalog"]
    require(type(catalog) is dict and catalog and all(type(key) is str and key and type(value) is str and value
                for key, value in catalog.items()), "Missing drain projection catalog")
    projections = {}
    for row in observation["projection"]:
        require(shape(row, 2) and matches(BINDING, row[0]) and row[0] in work and row[0] not in projections,
                "Foreign or repeated drain projection observation")
        binding, evidence = row
        projections[binding] = projection_matches(binding, work[binding][4], evidence, catalog)
    require(set(projections) == bindings, "Incomplete drain projection observation")

    receipts = defaultdict(list)
    receipt_keys = set()
    for row in observation["receipts"]:
        require(shape(row, 10) and matches(BINDING, row[0]) and row[0] in work and positive(row[1])
                and positive(row[2]) and row[1] <= row[2] <= work[row[0]][1]
                and type(row[3]) is str and row[3] in OUTCOMES and matches(POD, row[4])
                and positive(row[5]) and positive(row[6]) and row[5] <= row[6] <= observation["at_ns"]
                and transaction_id(row[7]) and count(row[8]) and count(row[9]), "Foreign or invalid drain receipt")
        binding, first, last, outcome, worker, claimed_ns, completed_ns, tx, observations, matching = row
        if deletion is not None and binding == deletion["binding"] and first <= deletion["recheck_generation"] <= last:
            require(outcome == "converged" and claimed_ns >= deletion["recheck_ns"],
                    "The deleted binding recheck has no later converged receipt")
        require((binding, last) not in receipt_keys, "Repeated drain receipt")
        require(observations == matching == 1, "Missing, repeated or foreign drain ACK observation")
        require(completed_ns < snapshot["db_at_ns"] or worker == snapshot["pod"][0],
                "Foreign worker acknowledged drain work after Ready=1")
        receipt_keys.add((binding, last))
        receipts[binding].append((first, last, outcome, tx))

    events = {}
    for row in observation["events"]:
        require(shape(row, 5) and matches(BINDING, row[0]) and positive(row[1]) and positive(row[2])
                and type(row[3]) is bool and transaction_id(row[4]), "Invalid drain event observation")
        binding, event, generation, reconciled, tx = row
        pair = binding, generation
        require(frozen_events.get(pair) == event and pair not in events, "Foreign or repeated drain event observation")
        events[pair] = (reconciled, tx)
    require(set(events) == set(frozen_events), "A frozen drain event disappeared")
    delete_pending = None
    if deletion is not None:
        observed = observation["deletion"]
        binding = deletion["binding"]
        if not deletion_ready(deletion, observed, observation["at_ns"]):
            delete_pending = binding
        projections[binding] = projections[binding] and not (observed["residue"] or observed["reader_fact"])
    return work, receipts, events, projections, delete_pending


def check_pairs(snapshot, pairs, frozen_events, observation):
    work, receipts, events, projections, delete_pending = check_observation(snapshot, pairs, frozen_events, observation)
    counters = dict.fromkeys(("initial_pairs", "closed_pairs", "remaining_pairs", "deleted_initial_pairs",
                              "deleted_closed_pairs", "deleted_remaining_pairs", "before_scale_debt_pairs",
                              "direct_pairs", "deferred_pairs", "initial_events", "closed_events",
                              "missing_pairs", "duplicate_pairs", "foreign_effects", "invalid_outcomes"), 0)
    counters["initial_pairs"] = len(pairs)
    counters["initial_events"] = len(events)
    by_binding = {}
    events_by_binding = defaultdict(list)
    for (binding, generation), state in events.items():
        events_by_binding[binding].append((generation, state))
    for binding, ranges in receipts.items():
        ordered = sorted(ranges)
        require(all(left[1] < right[0] for left, right in zip(ordered, ordered[1:])),
                "Repeated coverage of a drain generation")
        by_binding[binding] = ordered

    for pair, (initial_state, before_scale_debt) in pairs.items():
        binding, generation = pair
        requested, completed, failures, pass_result, state = work[binding]
        require(requested >= generation, "The drain work generation moved backwards")
        deleted = initial_state == "deleted"
        require(not deleted or state == "deleted", "A deleted drain binding reappeared")
        counters["deleted_initial_pairs"] += deleted
        counters["before_scale_debt_pairs"] += before_scale_debt
        ranges = by_binding.get(binding, ())
        covering = next((i for i, (first, last, _, _) in enumerate(ranges) if first <= generation <= last), None)
        if covering is None:
            require(completed < generation, "The completed counter skipped a drain generation receipt")
            counters["missing_pairs"] += 1
            continue
        first, last, outcome, tx = ranges[covering]
        require(last <= completed, "Drain receipt advanced beyond the completed counter")
        event = events.get(pair)
        if outcome == "deferred":
            # A later receipt can discharge a deferred interval through a
            # frozen event in that interval. Preserve that event's exact
            # generation and require the first later converged ACK to have
            # flipped it. A periodic receipt alone gives no transfer proof.
            linked = [state for event_generation, state in events_by_binding[binding]
                      if first <= event_generation <= last]
            next_first = last + 1
            for successor in ranges[covering + 1:]:
                successor_first, successor_last, successor_outcome, successor_tx = successor
                require(successor_first == next_first, "A deferred drain receipt chain has a generation gap")
                next_first = successor_last + 1
                if successor_outcome == "converged":
                    tx = successor_tx if linked else None
                    break
            else:
                tx = None
            if tx is None:
                counters["missing_pairs"] += 1
                continue
            require(all(reconciled and event_tx == tx for reconciled, event_tx in linked),
                    "A deferred drain event has no matching terminal effect")
        if event is not None:
            require(event == (True, tx), "A frozen drain event has no matching terminal effect")
        if failures or pass_result == "failed":
            counters["invalid_outcomes"] += 1
            continue
        if binding == delete_pending:
            counters["missing_pairs"] += 1
            continue
        if not projections[binding]:
            counters["foreign_effects"] += 1
            continue
        counters["closed_events"] += event is not None
        counters["closed_pairs"] += 1
        counters["deleted_closed_pairs"] += deleted
        counters["direct_pairs" if outcome == "converged" else "deferred_pairs"] += 1

    counters["remaining_pairs"] = counters["initial_pairs"] - counters["closed_pairs"]
    counters["deleted_remaining_pairs"] = counters["deleted_initial_pairs"] - counters["deleted_closed_pairs"]
    return counters


def validate_public(data):
    """Accept only complete anonymized AA-11 drain evidence."""
    keys = ("budget_seconds snapshot_delay_ns elapsed_ns "
            "initial_pairs closed_pairs remaining_pairs deleted_initial_pairs deleted_closed_pairs deleted_remaining_pairs "
            "before_scale_debt_pairs direct_pairs deferred_pairs initial_events closed_events "
            "missing_pairs duplicate_pairs foreign_effects invalid_outcomes")
    require(fields(data, keys) and all(count(n) for n in data.values()), "Invalid public drain measurements")
    require(data["budget_seconds"] == BUDGET_SECONDS
            and 0 <= data["snapshot_delay_ns"] <= data["elapsed_ns"] <= BUDGET_NS,
            "Invalid public drain budget")
    require(data["initial_pairs"] == data["closed_pairs"] == data["direct_pairs"] + data["deferred_pairs"] > 0
            and 0 < data["deleted_initial_pairs"] == data["deleted_closed_pairs"] <= data["initial_pairs"]
            and data["before_scale_debt_pairs"] <= data["initial_pairs"]
            and 0 < data["initial_events"] == data["closed_events"] <= data["initial_pairs"]
            and data["remaining_pairs"] == data["deleted_remaining_pairs"] == data["missing_pairs"]
            == data["duplicate_pairs"] == data["foreign_effects"] == data["invalid_outcomes"] == 0,
            "Incomplete or inconsistent public drain reconciliation")
    return dict(data)


def finish(site):
    """Check the immutable inventory using the deadline from the scale process."""
    snapshot, pairs, events = load_snapshot(site)
    deadline = snapshot["ready_ns"] + BUDGET_NS
    while clock_ns() <= deadline:
        verify_stage(site, snapshot)
        if clock_ns() > deadline:
            break
        observation = observe(site, pairs, events, snapshot["deletion"])
        summary = check_pairs(snapshot, pairs, events, observation)
        if summary["remaining_pairs"] == 0:
            verify_stage(site, snapshot)
            elapsed_ns = clock_ns() - snapshot["ready_ns"]
            if elapsed_ns <= BUDGET_NS:
                return validate_public({
                    **summary, "budget_seconds": BUDGET_SECONDS, "elapsed_ns": elapsed_ns,
                    "snapshot_delay_ns": snapshot["capture_ns"] - snapshot["ready_ns"],
                })
            break
        time.sleep(min(4, max(0, (deadline - clock_ns()) / NS)))
    raise DrainRejected("Frozen binding generations did not reconcile within 1200 seconds of Ready=1")
