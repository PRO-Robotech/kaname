package pg_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

type distPopulationTrace struct {
	t                                                                                           *testing.T
	phase                                                                                       string
	started, rrStarted, rcStarted, beforeRoot                                                   time.Time
	rrGo, rrCapture, rr, rcPrepare, rc, rootUpper, bulk, rebase                                 time.Duration
	captured                                                                                    bool
	coords, sources                                                                             map[string]int
	nCoords, nSources, nStates, nCommands, captureReads, prepareReads, captureRows, prepareRows int
	trials, prepareCalls, nErr                                                                  int
	minPrepareReads, maxPrepareReads                                                            int
	afterCapture                                                                                func()
}

func (o *distPopulationTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if o.phase == "" {
		return ctx
	}
	o.started = time.Now()
	sql := data.SQL
	if strings.HasPrefix(sql, "begin isolation level repeatable read") {
		o.rrStarted = o.started
		o.rcStarted = time.Time{}
		o.captured = false
	} else if strings.HasPrefix(sql, "begin") {
		o.rcStarted = o.started
	} else if strings.Contains(sql, "FROM kaname.authority_binding_stage_sequence_capture_v3(") || strings.Contains(sql, "FROM kaname.authority_binding_stage_capture_delta_v1(") || strings.Contains(sql, "FROM kaname.authority_binding_stage_capture_scoped_delta_v1(") {
		if o.phase != "full" {
			o.rrGo = o.started.Sub(o.rrStarted)
			o.captureRows, o.captureReads = data.Args[3].(int), data.Args[4].(int)
			var payload struct {
				Coordinates []struct {
					Type     string
					Commands []json.RawMessage
				}
				Sources []struct {
					Type   string
					Kind   int
					States []json.RawMessage
				}
			}
			require.NoError(o.t, json.Unmarshal(data.Args[0].([]byte), &payload))
			o.nCoords, o.nSources = len(payload.Coordinates), len(payload.Sources)
			o.coords, o.sources = map[string]int{}, map[string]int{}
			for _, c := range payload.Coordinates {
				o.coords[c.Type]++
				o.nCommands += len(c.Commands)
			}
			for _, s := range payload.Sources {
				o.sources[fmt.Sprintf("%d/%s", s.Kind, s.Type)]++
				o.nStates += len(s.States)
			}
		}
		o.captured = true
		o.trials++
		return context.WithValue(ctx, distPopulationQueryKey{}, "capture")
	} else if strings.Contains(sql, "FROM kaname.authority_binding_stage_rebase_delta_v1(") {
		o.beforeRoot = o.started
		return context.WithValue(ctx, distPopulationQueryKey{}, "rebase")
	} else if strings.Contains(sql, "FROM kaname.authority_binding_stage_apply_rejections_v1(") {
		return context.WithValue(ctx, distPopulationQueryKey{}, "bulk")
	} else if strings.Contains(sql, "FROM kaname.authority_binding_stage_sequence_prepare_v3(") {
		o.prepareCalls++
		o.prepareRows, o.prepareReads = data.Args[3].(int), data.Args[4].(int)
		if o.minPrepareReads > o.prepareReads || o.prepareCalls == 1 {
			o.minPrepareReads = o.prepareReads
		}
		if o.maxPrepareReads < o.prepareReads {
			o.maxPrepareReads = o.prepareReads
		}
		return context.WithValue(ctx, distPopulationQueryKey{}, "prepare")
	} else if sql == "commit" {
		return context.WithValue(ctx, distPopulationQueryKey{}, "commit")
	}
	return ctx
}

type distPopulationQueryKey struct{}

func (o *distPopulationTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if o.phase == "" {
		return
	}
	if data.Err != nil {
		o.nErr++
	}
	switch ctx.Value(distPopulationQueryKey{}) {
	case "capture":
		o.rrCapture = time.Since(o.started)
		if o.afterCapture != nil && data.Err == nil {
			o.afterCapture()
		}
	case "prepare":
		o.rcPrepare = time.Since(o.started)
	case "rebase":
		o.rebase = time.Since(o.started)
	case "bulk":
		o.bulk = time.Since(o.started)
	case "commit":
		if !o.rcStarted.IsZero() {
			o.rc = time.Since(o.rcStarted)
			if !o.beforeRoot.IsZero() {
				o.rootUpper = time.Since(o.beforeRoot)
			}
		} else if !o.rrStarted.IsZero() {
			o.rr = time.Since(o.rrStarted)
		}
	}
}

func TestDistPopulationPendingGen1(t *testing.T) {
	for _, pending := range []int{420, 0} {
		t.Run(fmt.Sprint(pending), func(t *testing.T) {
			world, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) {
				projectSeeds := 13
				if os.Getenv("KANAME_DIST_SCALED") != "" {
					projectSeeds = 70
				}
				for k := range projectSeeds {
					suffix := fmt.Sprintf("dpr%02d", k)
					_, a := kac127SeedUserAndAccount(t, r.ctx, r.admin, suffix)
					kac127SeedProject(t, r.ctx, r.admin, a, suffix)
				}
				for k := range 6 {
					u, a := kac127SeedUserAndAccount(t, r.ctx, r.admin, fmt.Sprintf("din%02d", k))
					if pending == 0 {
						continue
					}
					_, err := r.admin.Exec(r.ctx, `WITH invited AS (
	 INSERT INTO kaname.users(id,account_id,external_id,email,invite_status,invited_by,invite_expires_at)
	 SELECT 'usr'||lpad(g::text,17,'0'),$1,'','dpending-'||g::text||'@example.invalid','PENDING',$2,now()+interval '168 hours' FROM generate_series($3::int,$4::int) g RETURNING id,account_id)
	 INSERT INTO kaname.fga_outbox(event_type,payload)
	 SELECT 'fga.tuple.write',jsonb_build_object('user','account:'||account_id,'relation','account','object','iam_user:'||id) FROM invited`, a, u, k*70, (k+1)*70-1)
					require.NoError(t, err)
				}
			})
			r := world.r
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 3*time.Minute)
			t.Cleanup(cancel)
			r.ctx = ctx
			store := &personalBootstrapRegistrationObserver{regStore: regStore{inner: personalBootstrapRegistrationStore(t, r, seat)}}
			registrar, _, _ := admissionRegistrar(t, r, store)
			var id domain.AccessBindingID
			var projectID, userID string
			setup := time.Now()
			for i := range 30 {
				out, err := registrar.Execute(ctx, registration.Input{Email: fmt.Sprintf("dfresh-%d@example.invalid", i), Password: "correct-horse-battery-staple-9"})
				require.NoError(t, store.err)
				require.NoError(t, err)
				require.False(t, out.Invited)
				if i == 0 {
					userID = string(out.View.User.ID)
					require.NoError(t, r.runtime.QueryRow(ctx, `SELECT id,resource_id FROM kaname.access_bindings WHERE subject_id=$1 AND role_id=$2 AND resource_type='project' AND status='ACTIVE'`, userID, domain.ClusterAdminRoleID).Scan(&id, &projectID))
				}
			}
			if pending != 0 {
				for i := range 3 {
					out, err := registrar.Execute(ctx, registration.Input{Email: fmt.Sprintf("dpending-%d@example.invalid", i), Password: "correct-horse-battery-staple-9"})
					require.NoError(t, err)
					require.NoError(t, store.err)
					require.True(t, out.Invited)
				}
			}
			var projects, accounts, pendings, memberships, bindings int
			require.NoError(t, r.runtime.QueryRow(ctx, `SELECT (SELECT count(*) FROM kaname.projects),(SELECT count(*) FROM kaname.accounts),(SELECT count(*) FROM kaname.users WHERE invite_status='PENDING'),(SELECT count(*) FROM kaname.memberships WHERE state='PENDING'),(SELECT count(*) FROM kaname.access_bindings WHERE status='ACTIVE')`).Scan(&projects, &accounts, &pendings, &memberships, &bindings))
			t.Logf("INVENTORY pending_arm=%d projects=%d accounts=%d pending_users=%d pending_memberships=%d active_bindings=%d registration_total=%s", pending, projects, accounts, pendings, memberships, bindings, time.Since(setup))
			require.GreaterOrEqual(t, pendings, pending)
			require.GreaterOrEqual(t, memberships, pending)
			profile := os.Getenv("KANAME_DIST_PROFILE") != ""
			if profile {
				_, err := r.admin.Exec(ctx, `ALTER ROLE `+pgx.Identifier{r.role}.Sanitize()+` SET track_functions='all'`)
				require.NoError(t, err)
			}
			trace := &distPopulationTrace{t: t}
			engine := bindingStageEngine(t, r, trace)
			if os.Getenv("KANAME_DIST_DELTA_CHURN") != "" {
				queue := kanamepg.NewBindingWorkQueue(r.runtime, "dist-delta-probe")
				require.NoError(t, queue.RequestBinding(ctx, id, 1))
				claim, err := queue.ClaimBinding(ctx, time.Minute)
				require.NoError(t, err)
				require.Equal(t, id, claim.ID)
				trace.phase = "delta-churn"
				var newProjects []string
				var registrationTime time.Duration
				trace.afterCapture = func() {
					if len(newProjects) != 0 {
						return
					}
					started := time.Now()
					for i := range 4 {
						out, err := registrar.Execute(ctx, registration.Input{Email: fmt.Sprintf("dist-delta-%d@example.invalid", i), Password: "correct-horse-battery-staple-9"})
						require.NoError(t, store.err)
						require.NoError(t, err)
						require.False(t, out.Invited)
						var scoped string
						require.NoError(t, r.runtime.QueryRow(ctx, `SELECT id FROM kaname.projects WHERE account_id=$1 AND name='default'`, out.View.User.AccountID).Scan(&scoped))
						newProjects = append(newProjects, scoped)
					}
					registrationTime = time.Since(started)
				}
				started := time.Now()
				err = engine.SweepBinding(seed.WithBindingClaim(ctx, claim), id)
				t.Logf("DELTA_CHURN pending=%d projects=%d elapsed=%s fresh=%d registration_time=%s owner_capture=%s rr=%s rc=%s remaining_capture=%d/%d remaining_prepare=%d/%d captures=%d prepares=%d sql_errors=%d root_upper=%s bulk=%s rebase=%s error=%v", pending, projects, time.Since(started), len(newProjects), registrationTime, trace.rrCapture, trace.rr, trace.rc, trace.captureRows, trace.captureReads, trace.prepareRows, trace.prepareReads, trace.trials, trace.prepareCalls, trace.nErr, trace.rootUpper, trace.bulk, trace.rebase, err)
				require.NoError(t, err)
				require.Equal(t, 4, len(newProjects))
				require.Equal(t, 1, trace.trials)
				require.Equal(t, 1, trace.prepareCalls)
				require.Zero(t, trace.nErr)
				trace.phase = ""
				ok, err := queue.FinishBinding(ctx, claim, seed.BindingConvergeOutcomeConverged)
				require.NoError(t, err)
				require.True(t, ok)
				next, err := queue.ClaimBinding(ctx, time.Minute)
				require.NoError(t, err)
				require.Equal(t, id, next.ID)
				require.Greater(t, next.Generation, claim.Generation)
				require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(ctx, next), id))
				var rejected int
				require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*) FROM kaname.access_binding_target_members WHERE binding_id=$1 AND object_type='iam.project' AND object_id=ANY($2::text[]) AND verification_status='REJECTED'`, id, newProjects).Scan(&rejected))
				require.Equal(t, len(newProjects), rejected)
				return
			}
			if os.Getenv("KANAME_DIST_FORCE_CHURN") != "" {
				initial := time.Now()
				commits := 0
				trace.phase = "forced-churn"
				trace.afterCapture = func() {
					out, err := registrar.Execute(ctx, registration.Input{
						Email: fmt.Sprintf("forced-churn-%d@example.invalid", commits), Password: "correct-horse-battery-staple-9",
					})
					require.NoError(t, store.err)
					require.NoError(t, err)
					require.False(t, out.Invited)
					commits++
				}
				attemptErr := engine.SweepBinding(ctx, id)
				t.Logf("ROOT_CHURN elapsed=%s independent_registrations=%d capture_attempts=%d rc_prepares=%d sql_errors=%d error=%v",
					time.Since(initial), commits, trace.trials, trace.prepareCalls, trace.nErr, attemptErr)
				require.True(t, errors.Is(attemptErr, kaname.ErrBindingStageEpochChanged))
				require.Equal(t, trace.trials, commits)
				require.Zero(t, trace.prepareCalls)
				trace.phase = ""
				trace.afterCapture = nil
				require.NoError(t, engine.SweepBinding(ctx, id))
				return
			}
			for _, pass := range []struct {
				name string
				run  func(context.Context, domain.AccessBindingID) error
			}{{"sweep", engine.SweepBinding}, {"converge", engine.ConvergeBinding}, {"steady_sweep", engine.SweepBinding}, {"steady_converge", engine.ConvergeBinding}} {
				*trace = distPopulationTrace{t: t, phase: pass.name}
				start := time.Now()
				err := pass.run(ctx, id)
				elapsed := time.Since(start)
				trace.phase = ""
				t.Logf("PASS pending_arm=%d pass=%s total=%s go_rr_before_capture=%s owner_capture=%s rr_total=%s rc_prepare=%s rc_total=%s commands=%d coords=%d %v sources=%d states=%d %v remaining_capture=%d/%d remaining_prepare=%d/%d sql_errors=%d tries=%d prepare=%d err=%v", pending, pass.name, elapsed, trace.rrGo, trace.rrCapture, trace.rr, trace.rcPrepare, trace.rc, trace.nCommands, trace.nCoords, trace.coords, trace.nSources, trace.nStates, trace.sources, trace.captureRows, trace.captureReads, trace.prepareRows, trace.prepareReads, trace.nErr, trace.trials, trace.prepareCalls, err)
				require.NoError(t, err)
				require.True(t, ledgerHasTuple(t, ctx, r.runtime, id, "user:"+userID, "admin", "project:"+projectID))
			}
			if profile {
				rows, err := r.admin.Query(ctx, `SELECT funcname,calls,total_time,self_time FROM pg_stat_user_functions
    WHERE schemaname='kaname' ORDER BY self_time DESC LIMIT 27`)
				require.NoError(t, err)
				defer rows.Close()
				for rows.Next() {
					var name string
					var calls int64
					var total, self float64
					require.NoError(t, rows.Scan(&name, &calls, &total, &self))
					t.Logf("SQL_PROFILE function=%s calls=%d total_ms=%.1f self_ms=%.1f", name, calls, total, self)
				}
				require.NoError(t, rows.Err())
			}
			if os.Getenv("KANAME_DIST_SKIP_WORKER") != "" {
				return
			}
			*trace = distPopulationTrace{t: t, phase: "full"}
			queue := kanamepg.NewBindingWorkQueue(r.runtime, "dist-population-probe")
			runner := seed.NewBackfillRunner(engine, kanamepg.NewBackfillAdapter(r.runtime), seed.BackfillConfig{Work: queue, Interval: 5 * time.Minute})
			type result struct {
				census seed.BackfillResult
				err    error
			}
			completion := make(chan result, 1)
			start := time.Now()
			go func() { census, err := runner.RunOnce(ctx); completion <- result{census, err} }()
			var res seed.BackfillResult
			var err error
		loop:
			for {
				select {
				case response := <-completion:
					res, err = response.census, response.err
					break loop
				default:
				}
				claim, e := queue.ClaimBinding(ctx, 15*time.Second)
				require.NoError(t, e)
				if claim.ID == "" {
					time.Sleep(50 * time.Millisecond)
					continue
				}
				var attemptErr error
				if claim.Pass != "" {
					attemptErr = engine.ConvergeBinding(ctx, claim.ID)
				} else {
					attemptErr = engine.SweepBinding(ctx, claim.ID)
				}
				outcome := seed.BindingConvergeOutcomeConverged
				if attemptErr != nil {
					outcome = seed.BindingConvergeOutcomeFailed
					t.Logf("WORKER attempt error: %v", attemptErr)
				}
				applied, e := queue.FinishBinding(ctx, claim, outcome)
				require.NoError(t, e)
				require.True(t, applied)
			}
			elapsed := time.Since(start)
			trace.phase = ""
			t.Logf("FULL pending_arm=%d total=%s result=%+v min_rc_reads=%d max_rc_reads=%d SQLerrors=%d capture_calls=%d prepare_calls=%d err=%v", pending, elapsed, res, trace.minPrepareReads, trace.maxPrepareReads, trace.nErr, trace.trials, trace.prepareCalls, err)
			require.NoError(t, err)
			require.True(t, res.Executed)
			require.Equal(t, bindings, res.BindingsReconciled)
		})
	}
}

func TestDistBindingInventoryAuthorityDefinitions(t *testing.T) {
	r := writerProtocolRig(t)
	for _, name := range []string{
		"authority_binding_stage_sequence_capture_v3",
		"_authority_crud_storage_v3",
		"_authority_full_contract_storage_v3",
		"_authority_metadata_user_exports_v1",
		"authority_metadata_user_install_v1",
		"authority_metadata_service_account_access_label_ready_v1",
		"_authority_resource_coordinate_certificate_v2",
		"_authority_resource_ordinary_member_v2",
		"_authority_resource_special_member_core_v2",
	} {
		var source string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT p.prosrc FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='kaname' AND p.proname=$1`, name).Scan(&source))
		require.NoError(t, os.WriteFile("/tmp/aa-bind-sql-"+name, []byte(source), 0600))
	}
}
