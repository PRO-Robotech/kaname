# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the isolated Kind registration observer and its PostgreSQL contract."""

import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import Mock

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


if __name__ == "__main__":
    main()
