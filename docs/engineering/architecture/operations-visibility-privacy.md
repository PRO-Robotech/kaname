# Visibility of IAM operations

[Acceptance scenarios](../acceptance/operation-history-is-scoped-to-its-resource.md)
cover the contract for [kaname#1248](https://github.com/PRO-Robotech/kaname/issues/1248).

## Who can read which records

| Method | Required authority | Result |
| --- | --- | --- |
| `OperationService.Get` | Verified author within the admitted scope | Outcome. Additional fields require current authority on the resource and the fields. |
| `OperationService.Cancel` | Verified individual author within the admitted scope, before terminal completion | Outcome only. A committed creation cannot be cancelled while the worker is preparing its reply. |
| Seven resource `ListOperations` methods | Current `v_list` decision on the resource, restricted to the verified author | Short history of the caller's requests on this instance |
| The same methods with `all_authors=true` (REST `allAuthors=true`) | A live, explicit grant to this person on this instance | Short history of all authors on the instance |
| `AccountService.ListAllOperations` | Account owner, account admin or cluster admin, within the login scope | Short audit feed of this account generation |
| `InternalOperationsService.ListIamOperations` | Internal listener and `system_admin` on the cluster, with a verified session | Short cluster feed or its account subset |

The first public reply and repeated Get use the same permission checks.
For a detailed result the service asks the resource's own Get again, without
reusing cached approvals, and compares its authorized representation to the
stored result. A changed snapshot or a missing grant leaves the receipt.
The one-time credential material is delivered only by the issuing command.

A receipt contains the operation ID, completion state and numeric failure code
or empty success. A history row adds times and an action from a closed list.
It omits raw description, metadata, caller identity, resource snapshot, error
text and error details. A history grant confers no ordinary list, read,
mutation or cancellation privilege. Direct reads and cancellations of a
foreign ID return the same answer as for a missing ID.

Each list remains authenticated at assurance level 1. The descriptor uses
`scope_filtered` because the two modes ask different questions. Kaname checks
the view on each request. The SQL predicate applies before pagination.
A cursor binds the view, principal, credential or session, target and
generations. It cannot confer permission. A failure to check authority must
not be reported as a successful empty page.

A gateway using the earlier permission catalog still requires `v_list`
for both modes. Until it consumes the new catalog, a history-only grant
works on the direct Kaname REST and gRPC endpoints. Keep the grant scoped
to history. Adding `v_list` to satisfy an older gateway would broaden access.

## Identity and lifetime

A human login uses the current session on primary. A session can carry an
explicit global scope or a server-assigned account generation. An account
login cannot read an operation in a different account even when the same
person belongs to both. The trusted forwarder supplies the session record.
A directly presented session credential must still belong to its live family.
Standing credentials are recognized by the credential reader. A shared
service account alone cannot identify the end user. Different credentials of
that machine share only the minimal direct receipt. They cannot use Cancel,
even with the same machine key. Administrative and resource list permissions
remain separate decisions.

The admission and operation are inserted together. An operation uses its
typed command and the current owners of its target. The legacy search
columns on the operation are indexes only. Access bindings and roles can
have project parents. A global person has no tenant owner. A proposed ID
cannot attach a new operation to an existing object. A detached creation
worker carries a one-use proof into its own transaction. Inserting the
resource records its generation on that admission under the operation lock.
A rollback binds nothing. Orphan recovery consults this commit record and
does not reconstruct a result from a replacement. Deletion removes the
live mapping. A new object with a reused ID receives a new generation.

For a public project update or deletion, the worker locks the pending
operation and the project before the first change, including grant removal.
It verifies the original project and account generations on primary.
The typed result commits with the change, including a successful no-op.
Cancellation uses the same operation lock. An interrupted request still
pending during recovery has no committed write. The project's current
existence or absence cannot establish the outcome.

The author can still check the outcome of an unsuccessful creation or a
completed deletion in the original scope. Resource histories require the
live target and ancestor generations. Earlier rows without an admission
are absent from these views. The account audit feed uses the recorded
account generation, including for a removed child. The cluster feed is
registered on the internal listener only.

Key pairs and client secrets are obtained in the successful direct issue
reply. The durable result is assembled separately without one-time fields.
Polling cannot retrieve a missed secret. Recover by revoking and reissuing
the credential. The previous delayed erasure path is unnecessary for new
issues. Cleanup of earlier rows is independent.

### When a refusal may name a remaining object

The [deletion guard](../acceptance/deletion-refusals-name-the-remainder-and-the-step.md)
continues to choose the first blocker and the next step. The history
contract governs which of these facts may leave the service.

For an account or user deletion, the worker can record the first blocker
and the count observed by the deletion guard. Its internal record identifies
the original target and blocker generations. The terminal error must match
the recorded refusal, including its typed detail. An unavailable lookup
cannot be treated as an empty result.

A personal login can see its own current ownership, direct grant or group
membership when that relation still blocks its own removal. The disclosure
is limited to the relationship and the original count. For an account
deletion, the caller must be able to read both the account and the single
blocking child. One readable project cannot justify disclosing a count of
other projects. A recorded zero permits a retry hint only while the same
class is empty and the caller is still the person or the account owner.
The public response is reconstructed from these facts. Losing a grant,
replacing a blocker, losing evidence or using a shared service identity
leaves only the outcome code. Cancel and histories never contain these
details.

## Operating an explicit history grant

An operator uses a personal PostgreSQL login. The schema owner enrolls the
login for one account generation. A global enrollment covers global objects
only. A tenant role or a wildcard never enrolls an operator. The application
login must never be enrolled. The operator needs no table access, ownership,
membership in other roles or elevated attributes. There is no tenant-facing
grant-management endpoint.

The following psql examples use bound variables `operator`, `account`,
`kind`, `target`, `observer`, and `expires`. Use a finite expiration with a
time zone. For the one-time setup, the owner verifies a dedicated, existing
non-privileged login and runs the following transaction. Verify one inserted
row before committing. For a global operator, explicitly enroll the role
with both account columns NULL instead of using an account lookup.

```sql
BEGIN;
INSERT INTO kaname_history.operators(login_oid,login_name,account_id,account_generation)
SELECT r.oid,r.rolname,t.account_id,t.generation
FROM pg_roles r CROSS JOIN kaname.operation_live_target('iam.account', :'account') t
WHERE r.rolname=:'operator' AND r.rolcanlogin AND NOT r.rolsuper
  AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication AND NOT r.rolbypassrls;
GRANT USAGE ON SCHEMA kaname_history TO :"operator";
GRANT EXECUTE ON FUNCTION kaname_history.propose(text,text,text),
  kaname_history.issue(jsonb,timestamptz), kaname_history.withdraw(uuid) TO :"operator";
COMMIT;
```

Connect as the enrolled operator. Use one of `iam.account`, `iam.project`,
`iam.serviceAccount`, `iam.group`, `iam.role`, `iam.user` or `iam.accessBinding`.
The observer is an active person and, for tenant targets, the account owner
or a current active member. Inspect the resolved binding before issuing.

```sql
SELECT kaname_history.propose(:'kind', :'target', :'observer') AS proposal \gset
\echo :proposal
SELECT kaname_history.issue(:'proposal'::jsonb, :'expires'::timestamptz) AS grant_id \gset
\echo :grant_id
```

Save the returned grant ID. The grant is bound to the exact proposal.
If the target changed, resolve it again and verify the new proposal.
A single unwithdrawn grant exists for the binding. Withdraw it before
renewal, including after expiry. Withdrawal by ID also works after deletion.

```sql
SELECT kaname_history.withdraw(:'grant_id'::uuid);
```

Issuance and withdrawal each write an audit event in the same transaction.
The actor comes from the authenticated database session. Removing operator
enrollment stops future administration by that login. Existing grants are
independent and must be withdrawn separately. Include the `kaname_history`
schema when backing up the database. Verify the login names and OIDs on
restore before enabling administration.
