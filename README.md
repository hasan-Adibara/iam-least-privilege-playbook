# IAM least privilege playbook: measure what is used, not what is written

I do not need broad permissions to be granted to me. I need one role that was scoped in 2021 and never revisited. That is the attacker's chair, and I write this from it. Least privilege fails in the cloud not because teams cannot define it, but because every tool that measures it measures permissions, not use. IAM Access Analyzer tells you what a role could do; it stays silent about what the role actually does between 9 AM and 5 PM on a Tuesday. The gap between "can" and "does" is where every privilege escalation path I have ever exploited lives, and my position is that a least-privilege program that has not instrumented CloudTrail (or the Azure and GCP equivalents) for ninety days of actual API usage is not a program -- it is a guess with a policy document attached.

I call the gap itself the granted-used gap, and I treat it as a measurable quantity with a half-life. The gap opens the day a role is scoped generously "just in case," and it closes only through deliberate subtraction. Nothing in any cloud platform exerts pressure toward closure: adding a permission is one API call, removing one is a change request with an owner. So the gap grows until something external -- an audit, an incident, a playbook like this one -- measures it. Programs fail not because the gap is hidden but because nobody assigned a decay schedule to it.

## The confused deputy is the default state of cloud IAM

Every resource-based trust policy is a handshake, and a handshake with a wildcard is not a handshake -- it is an open door with a sign that says "knock politely". The classic AWS pattern: a role whose trust policy says `"Principal": {"AWS": "arn:aws:iam::111122223333:root"}` with no external ID condition, meaning any principal in that account can assume it, and any third party with a foothold there inherits whatever the role grants. This is the confused deputy problem, and it is not exotic -- it is how the S3 cross-account data exposures of the last decade mostly happened. The insight underneath: in the cloud, the lines of trust are not the account boundary; they are the trust policies, and most organizations have never read theirs end to end. A playbook that starts by dumping every AssumeRolePolicyDocument and flagging root principals, wildcard conditions, and absent `sts:ExternalId` requirements does more for least privilege than any permission-bounds lecture.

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

The lesson: privilege escalation in IAM is a graph problem, and reviewers think in lists. You must walk the graph: role A can pass role B, B can assume C, C has admin. No single policy looks broken; the composition is fatal. The same holds in GCP through `iam.serviceAccounts.actAs` and in Azure through `Microsoft.Authorization/*/write` in custom roles -- three clouds, one lesson: the unit of review must be the reachable path, not the individual grant.

## Usage data is the only honest scoping input

The core loop is unglamorous: pull CloudTrail, group by principal and action, keep the set actually used, subtract it from the policy, review the diff, deploy. The query that starts it is a few lines of Athena:

```
    SELECT useridentity.arn, eventname, count(*) AS calls
    FROM cloudtrail_logs
    WHERE eventtime > '2026-08-01'
    GROUP BY 1, 2 ORDER BY calls DESC;
```

IAM Access Analyzer's unused-access findings (unused permissions, unused roles, unused credentials) automate part of this, but the ninety-day human-reviewed version catches what analyzers classify as safe -- a role that calls `s3:GetObject` on one bucket while its policy grants it on forty. The time dimension matters most: least privilege is not a state, it is a decay process. Permissions drift toward breadth because adding is one click and removing is a change request. Any playbook that lacks a scheduled re-scoping cadence produces a clean IAM configuration exactly once, on the day of the audit.

## The operator's decision path

Fork one: scope from policy documents or from usage data first. The tempting option is policy-first, because reading JSON is faster than waiting on Athena. Wrong turn -- policy-first produces a list of things that look wrong, most of which the usage data would have acquitted, and the client spends its review energy on noise. Usage-first produces a diff where every row is already proven exercised. The order determines whether the least-privilege project is a negotiation or a subtraction.

Fork two, on finding an escalation path (PassRole plus RunInstances, say): demonstrate it or report it. The tempting move is the live demo, because a screenshot of `get-caller-identity` showing the admin role is unforgettable. But the demonstration requires `RunInstances` with the elevated profile, which creates a real billable instance, a real CloudTrail anomaly, and in hardened accounts a real GuardDuty finding. Wrong turn when the SOW does not buy exploitation. The middle path I actually take: `simulate-principal-policy` to prove both actions allowed, plus the policy JSON showing no condition -- an airtight paper chain with zero events. Save the live chain for engagements where the client explicitly asked to watch it work.

Fork three: ninety days of telemetry or a full year. Ninety days is the tempting default because it fits a quarter's worth of Athena scanning cheaply. Wrong more often than not, for the reason in my closing story: quarterly jobs, year-end exports, and migration replays all sit outside a 90-day window. What are the odds the one broad-permission job you scoped away fires on day 91? Higher than anyone budgets for. The honest answer is 90 days plus a named exception mechanism for everything the owner swears is periodic -- expiry-dated, so the exception cannot quietly become the new baseline.

## The arithmetic of the gap

The granted-used gap has real numbers. A role whose policy enumerates 120 actions and whose 90-day telemetry shows 9 distinct calls has a used ratio of 7.5% -- meaning 92.5% of its grant surface exists purely for whoever holds the role next. I have measured ratios under 10% on production pipeline roles more than once, and the measurement takes one query. Credential rotation changes the other axis: an access key used monthly and rotated never has a much smaller theft window than an identical key rotated never -- the difference is the value of what a stolen key can do, which is the gap again. And enumeration cost is trivially small on the attacker's side: walking the graph of 300 roles is a few hundred read events and a laptop script, so the defender might as well run the same walk first, since the attacker will not file a change request before doing it.

## IMDSv2 is a lesson about blast radius, not SSRF

The Instance Metadata Service is the most exploited single endpoint in cloud history, and AWS's answer -- IMDSv2, requiring a PUT token with hop-limit enforcement -- is the correct shape of a fix: make the credential unobtainable from the class of attacker (SSRF payloads) that was harvesting it. What the industry got wrong was treating it as an SSRF patch. It is a scoping control: instance credentials are now unusable by anything that cannot execute code on the host, which redraws the line around the workload instead of around the network segment. The consequence for the playbook: when you scope permissions for instance roles, scope them as if the credential will be read by an attacker -- because historically, it will be. An instance role that can read S3 across the account will, at some point, be read by someone you did not authorize.

## Third parties inherit your blast radius for free

SaaS vendors, CI platforms, and contractors routinely hold cross-account roles into your environment, and every one of them is a principal you did not hire but must defend against. The SolarWinds-era lesson generalizes: your IAM posture is the union of your configuration and the security of every principal your trust policies admit. I treat external role ARNs in trust policies as a first-class inventory item, each with a named business owner, a review date, and an external ID. Least privilege applied internally but not externally is a moat with the drawbridge permanently down -- the attacker simply enters through a partner whose security program you have never seen.

## The audit finding is the least valuable output

Everything above produces artifacts -- trust policy diffs, wildcard reports, usage histograms. None of it matters unless removal is enforced, and enforcement means policy-as-code in CI: tfsec and Checkov rules rejecting `"*"` actions in versioned Terraform, OPA policies blocking wildcard principals in trust policies at plan time, and a hard gate that no IAM change ships without a named owner and a review date. Least privilege is a deployment property, not a configuration property. A configuration can be corrected; a deployment property reproduces itself safely every time someone runs `terraform apply`. The organizations that get this right are the ones where the exception -- a temporarily broad role -- requires a ticket that expires, so breadth is structurally temporary.

## What the attacker leaves behind, and what the defender should watch

Escalation through over-broad IAM is quiet by design -- most of it is the legitimate API surface, used by a principal who now has reasons to use more of it. The telemetry that separates those cases:

| Signal | Telemetry source / field | Meaning | Noise |
|---|---|---|---|
| `AssumeRole` chain depth > 2 for one session | CloudTrail `roleChainArn`/principal diff | graph walking | low |
| `PassRole` to a service never used by that principal | CloudTrail eventName + resource | escalation attempt | very low |
| Newly created access key followed by AssumeRole | CloudTrail `CreateAccessKey` then `AssumeRole` | credential minting | low |
| Policy `PutRolePolicy` with wildcard Action | CloudTrail `Put*Policy` events | self-elevation | near zero |
| Unused-permission findings trending up | Access Analyzer unused-access | drift in motion | medium |

## Failure modes of the program itself

The playbook fails in recognizable ways, and each failure has a tell. Telemetry that shows *nothing* for a supposedly busy role usually means the log destination filter is wrong or the role works through a different principal (instance profiles, Lambda execution roles) -- the wrong recovery is scoping the role to zero and breaking production a week later; the right one is tracing the session chain back to the acting principal before subtracting anything. Simulation that says Deny for an action production demonstrably performs means a resource policy or permission boundary the simulator did not know about -- re-run with boundaries supplied instead of shipping the finding. And the quietest failure: the scoping review passes, the policy deploys, and six months later nothing has drifted -- because the CI gate was added but the exception tickets never expire. The tell is an exception list that only grows; the wrong recovery is another audit, the right one is expiry enforcement on the exception mechanism itself. A program you cannot measure decaying is a program that is not decaying, and that is the failure mode nobody notices until the incident report reads it aloud.

One story keeps me honest about this playbook. I once spent two days building a pristine least-privilege proposal for a client's CI roles, derived from sixty days of CloudTrail. The pipeline owner rejected it, correctly -- once a quarter, the release process re-ran a legacy migration step that needed the old broad permissions, and sixty days of telemetry had simply missed it. The lesson is not that usage data lies; it is that usage data is a sample with seasonality, and least-privilege rollouts need an expiry-dated exception mechanism, or they will be reverted the first time a quarterly job fails. The program that survives is the one that expects to be wrong occasionally and contains the blast radius of being wrong. I also re-run the usage query at handoff rather than trusting the proposal-phase numbers, because the ninety days that matter are the ones before the audit, not the ones after the proposal.

Least privilege is not the smallest set of permissions you can write -- it is the smallest set an attacker can profit from, and those are different sets measured by different evidence. Until your scoping is derived from observed API usage and enforced at deploy time, your IAM posture is a rumor about your infrastructure, not a description of it.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
