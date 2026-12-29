# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the isolated Kind registration observer and its PostgreSQL contract."""

import importlib.util
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import Mock, call, patch

SCRIPT = Path(__file__).resolve().parents[3] / "operator/test/kind/binding-commit-observer.py"
SPEC = importlib.util.spec_from_file_location("binding_commit_observer", SCRIPT)
observer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observer)

RUN = "0123456789ab"
USER = "usr" + "a" * 17
OTHER_USER = "usr" + "b" * 17
BOUND = 1_700_000_000_000_001_000
ROWS = [{"slot": 0, "user_id": USER, "invited": False, "before_commit_ns": BOUND}]


class BindingCommitObserverTest(TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.site = Mock()
        self.site.work = Path(work.name)
        self.run_marker = self.site.work / "binding-run-id"
        self.run_marker.write_text(RUN + "\n", encoding="ascii")

    def test_lifecycle_uses_only_shared_p8_schema_and_audit_metadata(self):
        schema = f"kaname_kind_aa11_{RUN}"
        observer.install(self.site)
        sql, = self.site.query.call_args.args
        self.assertTrue(sql.strip().startswith("BEGIN;"))
        self.assertTrue(sql.strip().endswith("COMMIT;"))
        self.assertIn("registration observer requires the private P8 schema", sql)
        self.assertIn(f"CREATE TABLE {schema}.registration_commits", sql)
        self.assertIn("AFTER INSERT ON kaname.audit_outbox DEFERRABLE INITIALLY DEFERRED", sql)
        self.assertIn("WHEN (NEW.event_type='iam.user.registered')", sql)
        self.assertIn("a.xmin=registration_xid::xid", sql)
        self.assertIn("s.xmin=registration_xid::xid", sql)
        self.assertIn("floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint * 1000", sql)
        self.assertIn("current_setting('fsync')='on'", sql)
        self.assertIn("current_setting('synchronous_commit')", sql)
        self.assertIn("SECURITY DEFINER SET search_path=pg_catalog,pg_temp", sql)
        self.assertIn(f"REVOKE ALL ON TABLE {schema}.registration_commits FROM PUBLIC", sql)
        self.assertIn("has_schema_privilege", sql)
        self.assertIn("has_table_privilege", sql)
        self.assertNotIn("user_login_methods", sql)
        self.assertNotIn("bearer_digest", sql)
        self.assertNotIn("CREATE SCHEMA", sql)
        observer.cleanup(self.site)
        sql, = self.site.query.call_args.args
        self.assertIn("IF observer IS NULL THEN\n        RETURN;", sql)
        self.assertIn(f"DROP TRIGGER aa11_registration_commit_{RUN} ON kaname.audit_outbox", sql)
        self.assertIn("t.tgfoid=to_regprocedure", sql)
        self.assertNotIn("DROP SCHEMA", sql)
        self.assertNotIn("CASCADE", sql)

    def test_collect_rechecks_the_links_and_returns_only_receipt_fields(self):
        self.site.query.return_value = ROWS
        self.assertEqual(observer.collect(self.site), ROWS)
        sql, = self.site.query.call_args.args
        self.assertTrue(sql.strip().startswith("BEGIN READ ONLY;"))
        self.assertIn("r.audit_id=a.audit_id AND r.session_id=a.session_id", sql)
        self.assertIn("r.xmin=r.registration_xid::xid", sql)
        self.assertIn("count(DISTINCT user_id)=count(*)", sql)
        self.assertNotIn("a.xmin", sql)
        self.assertNotIn("'audit_id'", sql)
        self.assertNotIn("'session_id',", sql)
        self.assertNotIn("'registration_xid'", sql)

    def test_invalid_run_and_schema_fail_before_queries(self):
        for run in ("fff", "A" * 12, RUN + ";"):
            self.run_marker.write_text(run, encoding="ascii")
            for action in (observer.install, observer.collect, observer.cleanup):
                with self.subTest(run=run, action=action), self.assertRaisesRegex(ValueError, "run marker"):
                    action(self.site)
        self.site.query.assert_not_called()
        for schema in ("other.schema", "a" * 64, "synthetic_sources"):
            with self.subTest(schema=schema), self.assertRaisesRegex(ValueError, "observer schema"):
                observer.render_observer_sql(observer.INSTALL_SQL, schema, "synthetic_sources", RUN)
        sql = observer.render_observer_sql(observer.INSTALL_SQL, "synthetic_observer", "synthetic_sources", RUN)
        self.assertNotIn("kaname.audit_outbox", sql)
        self.assertIn("AFTER INSERT ON synthetic_sources.audit_outbox", sql)

    def test_missing_duplicate_and_invalid_receipts_fail(self):
        for invalid in (None, [], ROWS * 2,
                        [*ROWS, dict(ROWS[0], slot=15)],
                        [*ROWS, dict(ROWS[0], user_id=OTHER_USER)],
                        [dict(ROWS[0], audit_id="private")], [dict(ROWS[0], invited=0)],
                        [dict(ROWS[0], invited=True)], [dict(ROWS[0], slot=True)],
                        [dict(ROWS[0], slot=450)], [dict(ROWS[0], user_id="invalid")],
                        [dict(ROWS[0], before_commit_ns=BOUND + 1)]):
            self.site.query.return_value = invalid
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "receipt"):
                observer.collect(self.site)

    def test_active_commands_keep_p8_and_commit_installation_separate(self):
        spec = importlib.util.spec_from_file_location("binding_active", SCRIPT.with_name("binding-active.py"))
        active = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(active)
        tools = Mock()
        for action, expected in (
            ("start-census", [call.checker.check(self.site), call.window.install(self.site)]),
            ("start-commit-observer", [call.commits.install(self.site)]),
            ("stop-commit-observer", [call.commits.cleanup(self.site)]),
            ("stop-census", [call.commits.cleanup(self.site), call.commits.cleanup(self.site),
                             call.window.cleanup(self.site)]),
        ):
            with self.subTest(action=action):
                tools.reset_mock()
                observers = {"window-check": tools.checker, "window": tools.window, "commit-observer": tools.commits}
                if action == "stop-census":
                    tools.commits.cleanup.side_effect = [active.Failed("CNPG observation failed with SQLSTATE 55P03"),
                                                         None]
                with patch("sys.argv", [str(SCRIPT), action]), \
                     patch.object(active, "Installation", return_value=self.site) as installation, \
                     patch.object(active, "tooling", side_effect=observers.__getitem__):
                    active.main()
                installation.assert_called_once_with()
                self.assertEqual(tools.mock_calls, expected)


class BindingObserverOrderTest(TestCase):
    def run_distribution(self, fail_at=""):
        with TemporaryDirectory() as directory:
            result = subprocess.run(
                ["bash", "-c", r"""
set -euo pipefail
fixtures=$1 work=$2 fail_at=$3
source "$fixtures/binding-distribution.sh"
trace() {
  printf '%s\n' "$*" >> "$work/trace"
  [[ "$*" != "$fail_at" ]]
}
binding_setup() { :; }
binding_scale() { trace "scale $*" || return 1; binding_stages+=("$1"); }
binding_quota_start() { :; }
binding_quota_signal() { :; }
binding_quota_wait() { trace "quota $*"; }
binding_quota_stop() { :; }
binding_quota_finish() { :; }
binding_clients_prepare() { trace clients-prepare; }
binding_clients_start() {
  [[ ! -e $work/binding-start ]] && trace clients-start || return 1
  binding_start=123
}
binding_clients_wait() { trace clients-wait; }
binding_clients_merge() { trace clients-merge; }
binding_clients_stop() { trace clients-stop; }
binding_direct_start() {
  trace direct-prepare || return 1
  # Reproduce a helper exiting before the inherited trap has been reset.
  (trap 'binding_distribution_cleanup "$?"' EXIT; :)
  (:) &
  binding_direct=$!
}
binding_direct_release() { trace direct-granted; }
binding_start_rights() {
  trace "rights ${2:-prepare}" || return 1
  if [[ -z ${2:-} ]]; then
    (:) &
    binding_rights=$!
  fi
}
binding_probe_pods() { :; }
binding_active() {
  trace "active $*" || return 1
  case "$1" in
    observe) [[ $(< "$work/binding-start") = "$2" ]];;
    interrupt) printf '%s\n' replacement-a replacement-b replacement-c;;
  esac
}
mktemp() {
  mkdir -- "$work/private" && printf '%s\n' "$work/private"
}
jq() {
  # Consume the complete pipeline like jq -s. Exiting before printf writes
  # can signal SIGPIPE to the producer and fail an otherwise valid run.
  local -a stages
  mapfile -t stages
  [[ "$*" = '-s .' && "${stages[*]}" = '1 3 5 3 1' ]] || return 1
  printf '[1,3,5,3,1]\n'
}
# A missing stub must fail without calling the actual stand.
python3() { return 99; }
kubectl() { return 99; }
for count in 1 3 5; do
  printf '[]\n' > "$work/binding-trials-$count.json"
  printf '[]\n' > "$work/binding-rate-$count.json"
done
binding_distribution synthetic-environment
""", "binding-order", str(SCRIPT.parent), directory, fail_at],
                env={"PATH": os.defpath}, text=True, capture_output=True, timeout=10, check=False,
            )
            work = Path(directory)
            return result, (work / "trace").read_text().splitlines(), (work / "binding-start").exists()

    def test_attach_after_preparation_and_remove_before_further_changes(self):
        result, events, started = self.run_distribution()
        self.assertEqual(result.returncode, 0, (result.stderr, events))
        self.assertTrue(started)
        expected = [
            "active start-census", "scale 3", "clients-prepare", "direct-prepare", "rights prepare", "quota before-replacement",
            "active start-commit-observer", "clients-start", "active observe 123",
            "active registration-commits", "clients-merge", "active stop-commit-observer",
            "rights delete", "active verify", "clients-stop", "active stop-census",
        ]
        self.assertNotIn("active restore", events)
        for stop in ("clients-stop", "active stop-census"):
            self.assertEqual(events.count(stop), 1, events)
        self.assertLess(events.index("clients-start"), events.index("direct-granted"))
        self.assertLess(events.index("direct-granted"), events.index("active interrupt"))
        start = events.index("active start-census")
        self.assertEqual([event for event in events[start:] if event in expected], expected)

    def test_preparation_or_observer_failure_stops_before_window(self):
        for failure in ("active start-census", "direct-prepare", "rights prepare", "quota before-replacement",
                        "active start-commit-observer"):
            with self.subTest(failure=failure):
                result, events, started = self.run_distribution(fail_at=failure)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertFalse(started)
                self.assertEqual(events[events.index(failure) + 1:], [
                    "clients-stop", "active stop-census", "active restore",
                ])

    def test_collection_merge_or_early_cleanup_failure_reaches_trap(self):
        post_load = ["active registration-commits", "clients-merge", "active stop-commit-observer"]
        for index, failure in enumerate(post_load):
            with self.subTest(failure=failure):
                result, events, started = self.run_distribution(fail_at=failure)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertTrue(started)
                self.assertEqual(events[events.index(post_load[0]):], [
                    *post_load[:index + 1], "clients-stop", "active stop-census", "active restore",
                ])


if __name__ == "__main__":
    main()
