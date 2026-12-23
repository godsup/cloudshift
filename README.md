# cloudshift

Translate AWS infrastructure into STACKIT Terraform, and say honestly what did not translate.

```
terraform show -json > state.json
cloudshift translate state.json -o out
```

or, with no Terraform state, read the account itself (read-only; see [Scanning a live AWS account](#scanning-a-live-aws-account)):

```
cloudshift scan --region eu-central-1 -o scan.json
cloudshift translate scan.json -o out
```

`out/` then contains Terraform for the `stackitcloud/stackit` provider (`providers.tf`, `variables.tf`, and one file per area: `network.tf`,
`security.tf`, `compute.tf`, `storage.tf`, `loadbalancer.tf`, `database.tf`, `kubernetes.tf`, `waf.tf`, `dns.tf`, `outputs.tf`; empty ones are skipped),
`GAP_REPORT.md` (read this first), `gap_report.json`, and `ir.json` (the neutral model, handy for debugging; it keeps the source ARNs, account ids included, so do not share it).

Covered so far (milestones M1 to M7):

| AWS | STACKIT | Notes |
|---|---|---|
| VPC, subnets | `stackit_network` | The VPC itself has no stable counterpart; each subnet becomes a network |
| Security groups and rules | `stackit_security_group`, `_rule` | Inline and separate rules are merged |
| Key pairs | `stackit_key_pair` | |
| EC2 instances, Elastic IPs | `stackit_server`, `_network_interface`, `_public_ip` | Needs an image id from you |
| EBS volumes, inline disks | `stackit_volume`, `_server_volume_attach` | Empty volumes; data is not copied |
| S3 buckets | `stackit_objectstorage_bucket` (+ credentials, compliance lock for object lock) | Versioning, lifecycle, policies are flagged, not translated |
| Network load balancers | `stackit_loadbalancer` | Listeners, target groups and attachments are folded in |
| Application load balancers | `stackit_application_load_balancer`, `stackit_alb_certificate` | Listeners, listener rules, target groups and certificates are folded in. Redirects, fixed responses, sign-in (OIDC/Cognito) rules, method and client-IP conditions have no counterpart: they are left out and reported, one row each |
| AWS WAF web ACLs (regional) | `stackit_alb_waf_configuration`, `_managed_rule_set`, `_custom_rule_group` | Referenced by `waf_config_name` on the load balancer's listeners. AWS managed groups for injection, XSS, known-bad inputs and OS or language exploits become the one OWASP Core Rule Set (similar purpose, not the same rules). Custom rules built from path, query, header, method, body-size, regex and IP-set tests are written in AWS priority order, with AND kept as one rule and OR split into several. Rate limits, country matches, negated conditions, CAPTCHA and challenge actions, bot and IP-reputation groups, text transformations the STACKIT WAF lacks, rule groups and pattern sets are left out and reported, each with what that lets through. A web ACL that blocked by default cannot be expressed (there is no default action) and is reported as such |
| RDS PostgreSQL | `stackit_postgresflex_instance`, `_user`, `_database` | Access list derived from security groups |
| EKS clusters and managed node groups | `stackit_ske_cluster` | One cluster resource with the node groups as node pools. The API access list is kept (`extensions.acl`); a private-only endpoint becomes `access_scope = "SNA"`, never a public one. Fargate, add-ons, access entries, OIDC/IAM roles for service accounts, Windows nodes and what runs inside the cluster are left out and reported, one row each |
| Route 53 public zones and records | `stackit_dns_zone`, `stackit_dns_record_set` | Aliases to a translated load balancer, and CNAMEs to its name, become A records for its new address; A records for a migrated server or load balancer follow it to its new public IP. Private zones, weighted/latency/failover/geolocation routing, aliases to CloudFront, S3 and other services, health checks, and the zone's own NS and SOA records are left out and reported, one row each |

Everything else in the state is listed in the gap report with the STACKIT counterpart, if one is known.

## Migration agents (`agents/`)

`agents/` holds **STACKIT Migration Agents**: a LangGraph multi-agent CLI that runs a whole migration around a
translation step: discovery, Terraform plan behind a human approval gate, apply or pull request, data migration
with verification and a cutover gate, and monitoring. It has its own README, tests and CI (`.github/workflows/agents.yml`).
Today it still has its own, simpler AWS-to-STACKIT mapping; the plan is to make cloudshift its translation engine.
See [`docs/merge-plan.md`](docs/merge-plan.md).

## Quick start (Windows PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\cloudshift translate examples\aws_state.json -o out
.venv\Scripts\python -m pytest
```

`.[dev]` includes the AWS library (boto3) that the live scan needs. To only use the scan, install `".[aws]"`.

`examples/out/` holds the output for the sample state, so you can read it without running anything. `examples/scan/` holds a scan of the **pretend** account the tests use (`scan.json`) and what `translate` makes of it (`out/`): a look at what the scan produces, not a real account.

Input must be **applied** state: `terraform show -json` output, or a `terraform.tfstate` file.
Plan files are rejected because they carry no real resource ids.

## Scanning a live AWS account

`cloudshift scan` asks AWS what exists and writes it in the shape of `terraform show -json`, so everything after it is the
same code that reads Terraform state. It is for accounts that were built by hand, or whose state you do not have.

```powershell
.venv\Scripts\cloudshift scan --print-policy > scan-policy.json    # the IAM policy to give the scanning identity; needs no AWS access
.venv\Scripts\cloudshift scan --region eu-central-1 --profile my-profile -o scan.json
.venv\Scripts\cloudshift translate scan.json -o out
```

- **Read-only.** Only calls named `Describe*`, `List*` or `Get*` are made; the scanner refuses to call anything else
  (a test tries). `--print-policy` prints an IAM policy that allows exactly the calls the scan makes (a test runs a scan
  and compares the two lists), with nothing like `s3:GetObject`, `kms:Decrypt` or `secretsmanager:GetSecretValue`.
- **Credentials** come from the usual AWS chain (profile, environment, SSO). cloudshift never asks for, stores or writes
  them. The command prints the last four digits of the account it is about to read, so you can see it is the right one.
- **One region per scan** (`--region`, or the one of your profile). Bucket lists are global, so each bucket's location is
  asked and only the ones in the scanned region are read. Route 53 and IAM are global and read once.
- **What is read**, with `--skip AREA` to leave one out: `network` (VPCs, subnets, security groups, key pairs, instances, volumes,
  Elastic IPs, gateways, route tables), `loadbalancers` (ALB/NLB, listeners, rules, target groups, targets, ACM certificates),
  `waf` (regional web ACLs, IP sets, associations, logging), `storage` (S3 bucket settings), `database` (RDS instances and
  subnet groups), `dns` (Route 53 zones, records, health checks), `kubernetes` (EKS clusters, node groups, Fargate profiles,
  add-ons, access entries, pod identities, OIDC providers), `inventory` (names of Lambda, SQS, SNS, DynamoDB, ElastiCache,
  EFS, ECR, CloudFront and Auto Scaling resources, so the report can say what they are).
- **Not read**, and the report says so: every other region; CloudFront-scope WAF; IAM users, roles and policies, KMS,
  Secrets Manager, CloudWatch, API Gateway, Aurora clusters and other services. Object contents, database passwords and
  private keys are never read (the APIs do not return passwords; the importer never looks for them).
- **Instance user data is off by default**, because it often holds passwords. `--include-user-data` reads it; it is then in the
  scan file and written into `compute.tf` by the generator, so only use it when you want that.
- **A failed read is never "nothing is configured".** Each failure is recorded against the resource it was about (or against
  the resource it is part of, such as the load balancer of a listener), shown on that resource in the gap report as a
  `redesign` finding, and listed in "What the live scan saw". The command then exits with status 3 and the file is still
  written. The errors S3 uses to say a setting does not exist (`NoSuchBucketPolicy` and the like) are not failures.
- **Left out on purpose:** instances that belong to an Auto Scaling group, EKS node group, Karpenter or EMR (the group is what
  gets translated), and the default VPC, its subnets and each VPC's `default` security group unless something scanned uses them.
  Both are listed in the report.
- **Privacy.** The scan file has no credentials and no separate account field, but ARNs contain the account id, and names,
  tags and addresses are in it. `ir.json` keeps the same ARNs. Treat both as confidential.

## How it works

```
AWS state --importer--> canonical model (IR) --generator--> STACKIT .tf + findings --report--> GAP_REPORT.md
live AWS --scan--> the same kind of state file ------^
```

| Piece | File | Job |
|---|---|---|
| Scanner | `src/cloudshift/scan/` | Live AWS -> a state file plus a `cloudshift_scan` record of what could not be read. `core.py` is the read-only gate and error handling, one module per area, `policy.py` the call table and IAM policy |
| IR | `src/cloudshift/ir/model.py` | Provider-neutral resources: network, firewall, key pair, VM, volume, bucket, network and application load balancer, PostgreSQL, DNS zone and record, Kubernetes cluster and node pool |
| Importer | `src/cloudshift/importers/aws_tfstate.py` | State -> IR. Folds multi-resource AWS constructs into one node (security group + rules, bucket + settings, load balancer + listeners + rules + target groups + certificates, volume + attachment), resolves ids, records what it could not translate |
| Generator | `src/cloudshift/generators/stackit_tf.py` | IR -> HCL, one finding per decision |
| HCL writer | `src/cloudshift/generators/hcl.py` | Small, escape-safe HCL emitter |
| Hints | `src/cloudshift/data/service_hints.yaml` | What to say about AWS resources with no translator yet |
| Sizing | `src/cloudshift/data/aws_instance_types.yaml` | vCPU and memory of AWS instance and database classes |
| Report | `src/cloudshift/report.py` | Findings -> Markdown and JSON |

Every finding has a fit: `direct`, `approximate`, `planned` (counterpart exists, translator not written),
`redesign` (needs a human or an app change), or `unsupported`.

Adding a second source cloud means a new importer that fills the same IR. Adding a second target means a new
generator that reads it. Neither touches the other.

## Adding an AWS resource type

1. Add a node class to `ir/model.py` and put it in the `AnyNode` union.
2. Add a builder for it in `importers/aws_tfstate.py` (register it in `KIND_FOR_TYPE` and `builders`).
3. Add a generator method in `generators/stackit_tf.py`; emit one finding per decision, using the honest fit.
4. Remove the type from `data/service_hints.yaml` (or leave it if it is only partly covered).
5. Add a case to `tests/fixtures/sample_show.json` and tests.

## What has and has not been checked

Checked: STACKIT resource and attribute names for everything in the table above were read from the provider docs
(main branch, 2026-12). The generated HCL parses, every reference in it resolves, and 377 tests pass. Tests were
also checked against deliberately broken generator and scanner code, so they do catch regressions.

**Not checked:**

- **The live scan has never been run against a real AWS account.** It was run against a pretend one (`tests/fakeaws.py`,
  `tests/fakeaccount.py`): a real boto3 session whose answers are canned. botocore checks every request against the real
  service models and every canned answer against the real response shapes, and the scanner is handed answers that raise when it
  reads a key the API does not have, so wrong operation names, parameters and keys are caught. What that cannot show: how the
  real services behave (throttling, huge accounts, regions without a service, the exact error codes that mean "not
  configured", settings that real answers carry in forms I did not think of). The models are those of boto3 1.45.1; the
  floor `boto3>=1.34` is a guess, and an older library fails loudly (a missing method or parameter is a recorded failed read).
- The IAM policy is built from the call list. Its service prefixes are checked against botocore; the S3 action names that
  differ from their operations (`ListBuckets` is `s3:ListAllMyBuckets`, and so on) are from my knowledge of the IAM docs and
  were not checked against a live IAM. If the first real scan reports `AccessDenied` for a call the policy should allow, that is the place to look.
- The code was never run through `tofu validate` or `plan`, and never applied to a STACKIT project.
- Machine types and PostgreSQL flavors are **not** hard-coded. Terraform looks them up (`data "stackit_machine_type"`
  with an exact vCPU and RAM filter, `data "stackit_postgresflex_flavors"`), so a project without an exactly matching
  shape fails at plan time. To pin literal names offline, pass `--machine-types FILE`:
  `{verified: true, machine_types: [{name: ..., vcpus: 2, memory_gb: 4}, ...]}`.
- Storage classes (`storage_premium_perf1` for disks, `premium-perf2-stackit` for databases) come from the docs'
  examples, not from a list of what your project offers.
- Application load balancer behaviour is the least certain part. The docs do not say in which order rules are tried,
  whether the longest prefix wins, whether unmatched requests on a host fall back to host `*`, or what `web_socket`
  defaults to. The generator writes rules in AWS priority order, gives every host its own copy of the default rule, and
  sets `web_socket = true`; `plan_id = "p10"` and `interval_jitter = "0.010s"` are guesses from the docs example. Send a
  test request for every route before you rely on it.
- Kubernetes: the docs give no length or character limits for cluster and node pool names, or the Kubernetes versions
  a project can use, so names and the AWS version string (`kubernetes_version_min`) are written as they are and may be
  refused. The cluster is created without `network.id` (it needs a network of a STACKIT Network Area, which the AWS
  state cannot tell us), so check how its workloads reach your other resources; the cluster's outgoing address ranges
  are exported for allow-lists. `access_scope = "SNA"` and audit log forwarding are documented as private previews. A
  cluster with no managed node group gets a placeholder pool you must size. Whether a pool may scale to zero is not
  documented. Node machine types use the same lookup as servers and were not checked against what SKE accepts.
- DNS: the docs describe a record set's `name` as a valid domain and show a short name in the example. The generator
  writes the full name without a trailing dot; check the plan. The docs name only A and CNAME as record types; MX, TXT,
  SRV, NS, CAA and AAAA are assumed to work, and anything else is flagged. TXT values are copied with the quotes
  Route 53 stores, which STACKIT may not want. `stackit_public_ip` for a load balancer's `external_address` follows the
  docs examples but was not tried. A load balancer that no record points at keeps an ephemeral address; one that a
  record points at gets a reserved public IP, which is a different address from the AWS one.
- WAF: the provider docs show only a few of the operator, variable, transformation and action names. The rest come from
  the STACKIT SDK source, and what they do is assumed to match ModSecurity (an `ACTION_ALLOW` that ends evaluation, an
  `ACTION_PASS` that continues it, conditions of one rule that must all match, a comma-separated list for `OPERATOR_IP_MATCH`).
  The docs do not say in which order rules, or the managed rule set and the custom rule group, are evaluated, so the
  generator writes custom rules in AWS priority order and flags every allow rule that came before a managed group. The
  WAF API is described as an alpha version. Whether the OWASP Core Rule Set is a fair stand-in for AWS's managed groups
  is a security judgement only you can make: run it in log-only mode on real traffic first. A counting group on its
  own is not generated (a STACKIT rule set blocks by default, and its rule ids are only known after it exists); next to a
  blocking group the same rule set covers it, so it blocks too, and the report says so.
- DNS cut-over is yours: nothing changes for users until the name servers at your registrar point at STACKIT, and
  until then the old and new names resolve to different places. Lower TTLs first.
- Certificates: ACM never exports private keys, and the importer never reads key material from the state. You supply
  the PEM key and certificate through sensitive variables.
- Zone names (`eu01-1`..`3`), the performance class, label rules, default egress behaviour of security groups,
  and what `routed = true` means for cross-network traffic are assumptions. The report lists them.
- The provider's `vpc`, IAM and routing table resources are experimental, so they are not used.
- `service_hints.yaml` is a starting point. Re-check it against the current provider.

## Not covered yet

WAF features the STACKIT WAF has no counterpart for (rate limits, country matches, negation, CAPTCHA, bot control, rule groups
and regex pattern sets, request logging to a destination; they are reported), other RDS engines
(MariaDB, SQL Server; MySQL has no counterpart), private DNS zones (the provider has none), DNS health checks and routing
policies, aliases to another record in the same zone, EKS Fargate, add-ons, access entries and IAM roles for service
accounts, self-managed and Karpenter nodes, anything that runs inside a cluster (manifests, Helm charts, images, volumes),
IAM, routing tables, NAT. Scanning more than one region at once, CloudFront-scope WAF, and settings of services the scan
only lists by name (Lambda, SQS, SNS, DynamoDB, ElastiCache, EFS, ECR, CloudFront, Auto Scaling). Data migration of any kind: volumes, buckets
and databases are created empty. These are the next milestones; the gap report already names the STACKIT resources
to use.
