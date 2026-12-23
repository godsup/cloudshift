# Merge plan: cloudshift + migration agents

Status and next steps for turning this repository into one product. Written 2026-12-23 so the next session can pick up.

## Where things are

- `src/cloudshift/`: the translator (AWS Terraform state or live scan -> neutral model -> STACKIT Terraform + gap report).
  377 tests.
- `agents/`: STACKIT Migration Agents, moved here with its history from `godsup/langgraph` (branch
  `claude/build-request-0t47sw`, PR #1 there). LangGraph orchestration, LLM explanations, approval tokens, audit log,
  data migration, cutover, monitoring, mock demo. 109 tests (2 need rclone). Its review fixes for the deployment and
  data migration agents are done; monitoring and discovery review fixes and a per-run lock are still open.
- CI: `.github/workflows/cloudshift.yml` (tests on Python 3.10 and 3.12, examples up to date) and
  `.github/workflows/agents.yml` (lint, tests, mock demo, Terraform fmt and validate).

## Validation of cloudshift's Terraform (step 1, done)

Both examples (`examples/out`, `examples/scan/out`; 98 resources) were run through `terraform validate` with
Terraform 1.17.3 and `stackitcloud/stackit` v0.125.1 (built from the official source). `terraform fmt` is clean.
WAF, DNS zones, machine-type lookups, ALB listener rules, SKE `extensions` and `access_scope = "SNA"` all pass.

Two bugs (5 errors):

1. **CNAME values need a trailing dot.** The provider's record-set validator requires an FQDN ending in `.` for
   CNAME (`validate.RecordSet()`); cloudshift writes `example.com`. Fix in `_dns_record`
   (`generators/stackit_tf.py`). MX, NS and SRV targets are hostnames too; the provider does not check them locally,
   so add the dot there as well and flag it.
2. **A network load balancer takes exactly one network** (`networks`: `SizeBetween(1, 1)` in
   `services/loadbalancer`). `_lb_networks` writes a listener network and a target network when they differ. Write
   one network and report targets in other networks as `redesign`. The ALB allows up to two and is fine.

Not provable offline (needs one `terraform plan` against a sandbox project): SKE cluster and node pool name limits
(no client-side validator), offered Kubernetes versions (cloudshift writes AWS's version string), `plan_id = "p10"`,
and whether matching machine types and PostgreSQL flavors exist.

The agents' own Terraform also validates against v0.125.1 (it was written for v0.119.0).

## Next steps

1. Fix the two bugs above, with tests, and add a `terraform validate` step to `cloudshift.yml`.
2. Wire the Discovery agent to cloudshift's scanner/importer: scan (or state file) -> IR, findings become the run's
   gaps, the LLM explains them and picks between ambiguous options.
3. Wire the Deployment agent to cloudshift's generator; keep validate, plan, approval-bound apply/PR.
4. Small adapter IR -> migration plan so reports, cost estimate, data migration and monitoring keep working.
5. Retire `agents/src/migrate/mapping.py`, `terraform.py` and the `.tf.j2` templates; rebuild the mock fixture from
   cloudshift's pretend account; run the full mock demo end to end.

Known conflicts to settle while wiring (cloudshift's behaviour wins unless validation or a plan says otherwise):
machine types looked up at plan time (cloudshift) vs. from a catalogue (agents); `access_scope = "SNA"` is a
private preview that the agents' tests forbid; SKE names written as-is (cloudshift) vs. shortened to 11 characters
(agents).
