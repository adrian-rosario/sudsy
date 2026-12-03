# Sudsy

A small, **read-only** AWS account hygiene & cost scanner, written in Go with the
AWS SDK for Go v2. It flags idle/wasteful resources and a few security gaps, and
prints an informational note on which domains still receive email. All API calls are
`Describe` / `List` / `Get` — Sudsy never changes anything.

## Build & run

```bash
go mod tidy          # fetches the AWS SDK v2 modules (first run only)
go build -o sudsy .
./sudsy --profile personal --region us-east-1 --days 90
# optional Markdown report:
./sudsy --profile personal --region us-east-1 --markdown report.md
```

Flags:

| Flag | Default | Meaning |
|---|---|---|
| `--profile` | (default creds) | AWS shared-config profile |
| `--region` | `us-east-1` | region to scan |
| `--days` | `90` | age threshold for old snapshots & access keys |
| `--markdown` | (off) | also write a Markdown report to this path |

## What it checks

**Waste / cost**
- Unattached EBS volumes (billed while detached)
- Unassociated Elastic IPs (billed while idle)
- NAT gateways (always billed, ~$32/mo each + data)
- Unattached network interfaces (ENIs)
- Stopped EC2 instances (their EBS is still billed)
- EBS snapshots older than `--days`
- Security groups not attached to any ENI
- CloudWatch log groups with no retention (kept forever)

**Security**
- S3 buckets that are public-risk (no/partial public-access block) or lack default encryption
- IAM users without MFA, and access keys older than `--days`

**Info**
- Route 53 hosted zones — which still receive email (MX present)
- **Actual spend last full month** (total + EBS snapshots) via Cost Explorer — the real,
  incremental snapshot figure, so you trust billing over the per-snapshot list-price
  estimates. (Needs `ce:GetCostAndUsage`; each CE call costs $0.01.)

## What it found (first run)

Run across two AWS accounts on day one, Sudsy surfaced **~$900/year of verified,
recurring recoverable spend**, plus a set of security and hygiene items:

- **Idle NAT gateways** billing ~$32/mo each with no compute behind them — the single
  biggest find (~$768/yr), confirmed and removed.
- **Unassociated Elastic IPs** billing while unused.
- A **stopped GPU instance** still paying for its EBS.
- **Security findings:** access keys 1–2 years overdue for rotation, a service user
  carrying duplicate keys, and S3 buckets with no public-access block.
- **~25 orphaned experiment Lambda functions** with unbounded log retention.

**A note on rigor:** Sudsy's first pass flagged a large EBS-snapshot / AWS-Backup cost
by sizing each snapshot at full price. Cross-checking against **Cost Explorer** showed
the real figure was ~$17/mo, not the estimate — because **EBS snapshots are
incremental** (only changed blocks bill after the baseline). The estimate was corrected
and the backup plan (a sane 14-day daily retention) left as-is. Lesson baked into the
tool: estimates are an upper bound; verify against actual billing before acting.

All checks are read-only — findings were remediated separately via a documented runbook.

## Notes

- **Region-scoped vs global:** EC2, ENIs, NAT, snapshots, log groups are per-region
  (set `--region`); S3, IAM, and Route 53 are account-global and are scanned regardless.
- **Permissions:** needs read access to EC2, S3, Route 53, IAM, CloudWatch Logs, and STS.
  If a check lacks permission it reports the error and the rest still run.
- **"Unused" security groups** means "not on any ENI" — a group can still be referenced
  by RDS/ELB or another SG, so verify before deleting.
- **Roadmap ideas:** multi-region sweep, RDS idle/old-snapshot checks, Cost Explorer
  last-month summary, concurrency across regions, `--json` output.
