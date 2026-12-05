# Accounting recovery phase 1

Offline implementation only. No live state, device, credentials, network,
firewall, deployment, or panel changes are part of this phase.

`begin_epoch(identity)` retains legacy behavior: no never-launched evidence.
The runtime opts in with `preflight=True`. A versioned `meta` entry keyed by
epoch records the device, epoch start, revision, measured usage, reserve,
activation, and last observation. Epoch creation and marker insertion share
one transaction; there is no schema migration.

After validation, exposure removes the marker in its own committed
transaction. It rejects an enclosing transaction. Admission likewise rejects
an enclosing transaction, then rechecks policy, faults, epoch, revision and
clock inside a second SQLite writer transaction. The writer lock remains held
through worker construction; other processes cannot commit a policy change
between the final check and construction. Independent reads observe that the
previous proof deletion was already committed.

The constructor cleans up its owned guard if initial lease delivery fails.
An attempted constructor is treated as exposed even if no Worker is returned.
Existing subsequent worker-failure policy is unchanged.

Recovery still follows the existing guard-quiescence wait. Matching preflight
evidence requires an open epoch belonging to the current device, zero epoch
counters, unchanged sample/start time and snapshot, and no acknowledged lease
or runtime revision. Such an epoch closes without adding reserve or a first-use
time fault. Missing, malformed, foreign, stale, inconsistent, and legacy
markers supply no evidence. Sampling and acknowledgement invalidate evidence
atomically; closing deletes it, and recovery removes orphan markers.

For exposed epochs, recovery retains measured counters as a lower bound and
records uncertainty. Finite quota retains the entire existing conservative
reserve. Automatic readmission is allowed only with no finite quota, no prior
fault or time fault, and either no first-use duration or an existing activation.
Activation and deadlines are preserved exactly. Clock checks remain effective;
revoked, disabled, or expired profiles cannot be admitted. Recovery never
invents first use, resets usage, clears a prior fault, or restores old allowance.
Repeated recovery does not change already closed accounting.

A crash before exposure commits can recover cleanly using the durable marker.
A crash after that commit, even before construction actually begins, must be
conservative. A marker proves only never-launched: it does not prove that an
exposed worker remained idle. An unused timed profile after actual worker
exposure still needs stronger ingress/accounting proof before automatic recovery
can be safe. There is no exact final-tail accounting claim.

Validation uses temporary synthetic databases, mocked constructors and network
probes, and existing local synthetic guard lifecycle tests. Tests cover both
crash windows, commit order, transaction nesting/rollback, invalid and absent
proof, constructor cleanup, quota, first-use activation, prior faults, policy
changes, and recovery idempotence. No real device use or external-network test
was performed. Operator validation of real guard quiescence, ingress exposure,
and crash behavior remains necessary before deployment; this phase does not
establish connectivity through every network restriction.
