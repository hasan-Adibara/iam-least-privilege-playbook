# IAM least privilege playbook: measure what is used, not what is written

Least privilege fails in the cloud not because teams cannot define it, but because every tool that measures it measures permissions, not use. IAM Access Analyzer tells you what a role could do; it stays silent about what the role actually does between 9 AM and 5 PM on a Tuesday. The gap between "can" and "does" is where every privilege escalation path I have ever exploited lives, and my position is that a least-privilege program that has not instrumented CloudTrail (or the Azure and GCP equivalents) for ninety days of actual API usage is not a program -- it is a guess with a policy document attached. I write this from the attacker's chair: I do not need broad permissions to be granted to me. I need one role that was scoped in 2021 and never revisited.

## The confused deputy is the default state of cloud IAM

Every resource-based trust policy is a handshake, and a handshake with a wildcard is not a handshake -- it is an open door with a sign that says "knock politely". The classic AWS pattern: a role whose trust policy says `"Principal": {"AWS": "arn:aws:iam::111122223333:root"}` with no external ID condition, meaning any principal in that account can assume it, and any third party with a foothold there inherits whatever the role grants. This is the confused deputy problem, and it is not exotic -- it is how the S3 cross-account data exposures of the last decade mostly happened. The second-order meaning is that trust boundaries in the cloud are not the account boundary; they are the trust policies, and most organizations have never read theirs end to end. A playbook that starts by dumping every AssumeRolePolicyDocument and flagging root principals, wildcard conditions, and absent `sts:ExternalId` requirements does more for least privilege than any permission-bounds lecture.

## Wildcards are how escalation paths are minted

`Action: "s3:*"` on `Resource: "*"` is the obvious offender, but the dangerous wildcards are subtler: `iam:PassRole` without a resource condition, `sts:AssumeRole` scoped to `arn:aws:iam::*:role/*`, or a `*` in a KMS key policy that lets a low-privilege principal decrypt data it was never meant to see. The escalation chain I look for first on any AWS engagement: a developer role with `iam:PassRole` plus `ec2:RunInstances` or `lambda:CreateFunction` -- pass a more privileged role into a workload I control and I am that role. The fix is trivially expressible and almost never applied:

```
    {
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "arn:aws:iam::123456789012:role/AnalyticsPipeline",
      "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}
    }
```

The second-order lesson is that privilege escalation in IAM is a graph problem, and reviewers think in lists. You must walk the graph: role A can pass role B, B can assume C, C has admin. No single policy looks broken; the composition is fatal. The same holds in GCP through `iam.serviceAccounts.actAs` and in Azure through `Microsoft.Authorization/*/write` in custom roles -- three clouds, one lesson: the unit of review must be the reachable path, not the individual grant.

## Usage data is the only honest scoping input

The core loop is unglamorous: pull CloudTrail, group by principal and action, keep the set actually used, subtract it from the policy, review the diff, deploy. The query that starts it is a few lines of Athena:

```
    SELECT useridentity.arn, eventname, count(*) AS calls
    FROM cloudtrail_logs
    WHERE eventtime > '2026-08-01'
    GROUP BY 1, 2 ORDER BY calls DESC;
```

IAM Access Analyzer's unused-access findings (unused permissions, unused roles, unused credentials) automate part of this, but the ninety-day human-reviewed version catches what analyzers classify as safe -- a role that calls `s3:GetObject` on one bucket while its policy grants it on forty. Second-order meaning: least privilege is not a state, it is a decay process. Permissions drift toward breadth because adding is one click and removing is a change request. Any playbook that lacks a scheduled re-scoping cadence produces a clean IAM configuration exactly once, on the day of the audit.

## IMDSv2 is a lesson about blast radius, not SSRF

The Instance Metadata Service is the most exploited single endpoint in cloud history, and AWS's answer -- IMDSv2, requiring a PUT token with hop-limit enforcement -- is the correct shape of a fix: make the credential unobtainable from the class of attacker (SSRF payloads) that was harvesting it. What the industry got wrong was treating it as an SSRF patch. It is a scoping control: instance credentials are now unusable by anything that cannot execute code on the host, which redraws the trust boundary around the workload instead of around the network segment. The second-order insight for the playbook: when you scope permissions for instance roles, scope them as if the credential will be read by an attacker -- because historically, it will be. An instance role that can read S3 across the account will, at some point, be read by someone you did not authorize.

## Third parties inherit your blast radius for free

SaaS vendors, CI platforms, and contractors routinely hold cross-account roles into your environment, and every one of them is a principal you did not hire but must defend against. The SolarWinds-era lesson generalizes: your IAM posture is the union of your configuration and the security of every principal your trust policies admit. I treat external role ARNs in trust policies as a first-class inventory item, each with a named business owner, a review date, and an external ID. The second-order meaning is that least privilege applied internally but not externally is a moat with the drawbridge permanently down -- the attacker simply enters through a partner whose security program you have never seen.

## The audit finding is the least valuable output

Everything above produces artifacts -- trust policy diffs, wildcard reports, usage histograms. None of it matters unless removal is enforced, and enforcement means policy-as-code in CI: tfsec and Checkov rules rejecting `"*"` actions in versioned Terraform, OPA policies blocking wildcard principals in trust policies at plan time, and a hard gate that no IAM change ships without a named owner and a review date. Second-order meaning: least privilege is a deployment property, not a configuration property. A configuration can be corrected; a deployment property reproduces itself safely every time someone runs `terraform apply`. The organizations that get this right are the ones where the exception -- a temporarily broad role -- requires a ticket that expires, so breadth is structurally temporary.

## What the attacker leaves behind, and what the defender should watch

Escalation through over-broad IAM is quiet by design -- most of it is the legitimate API surface, used by a principal who now has reasons to use more of it. The telemetry that separates those cases:

| Signal | Telemetry source / field | Meaning | Noise |
|---|---|---|---|
| `AssumeRole` chain depth > 2 for one session | CloudTrail `roleChainArn`/principal diff | graph walking | low |
| `PassRole` to a service never used by that principal | CloudTrail eventName + resource | escalation attempt | very low |
| Newly created access key followed by AssumeRole | CloudTrail `CreateAccessKey` then `AssumeRole` | credential minting | low |
| Policy `PutRolePolicy` with wildcard Action | CloudTrail `Put*Policy` events | self-elevation | near zero |
| Unused-permission findings trending up | Access Analyzer unused-access | drift in motion | medium |

A field note that keeps me honest about this playbook: I once spent two days building a pristine least-privilege proposal for a client's CI roles, derived from sixty days of CloudTrail. The pipeline owner rejected it, correctly -- once a quarter, the release process re-ran a legacy migration step that needed the old broad permissions, and sixty days of telemetry had simply missed it. The lesson is not that usage data lies; it is that usage data is a sample with seasonality, and least-privilege rollouts need an expiry-dated exception mechanism, or they will be reverted the first time a quarterly job fails. The program that survives is the one that expects to be wrong occasionally and contains the blast radius of being wrong. I also re-run the usage query at handoff rather than trusting the proposal-phase numbers, because the ninety days that matter are the ones before the audit, not the ones after the proposal.

## What I would put my name on

Least privilege is not the smallest set of permissions you can write -- it is the smallest set an attacker can profit from, and those are different sets measured by different evidence. Until your scoping is derived from observed API usage and enforced at deploy time, your IAM posture is a rumor about your infrastructure, not a description of it.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
