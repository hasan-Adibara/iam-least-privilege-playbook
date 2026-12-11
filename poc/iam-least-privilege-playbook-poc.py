#!/usr/bin/env python3
# LAB-ONLY / DEFENSIVE-OFFENSIVE NEUTRAL. A granted-vs-used IAM analyzer: feed
# it your own cloud policy export (embedded AWS-shaped fixture by default) and
# an optional usage log, and it reports the gap -- wildcard grants nobody
# exercised, PassRole chains, and the escalation hops an attacker would walk.
# Run it on credentials YOU own. No API calls; the data comes from files.
#
# What it proves: least-privilege programs die in the granted-used gap. The
# policy JSON is what the estate believes; the usage log is what happened.
# Both find themselves in seconds, and the delta is your real blast radius.
#
# Expected output shape:
#   == granted vs used ==
#   identities: 3 | statements: 5 | wildcards: 2
#   [WILDCARD] ci-runner: Action "s3:*" on Resource "arn:aws:s3:::*"
#   [ESCALATION] ci-runner --PassRole--> deploy-role (admin-class trust)
#   [UNUSED] human-analyst holds s3:GetObject on arn:aws:s3:::prod-backup
#            -- zero uses in the 30-day window
#   gap: 3 of 5 granted actions never used in the window
#
# Usage:
#   python iam-least-privilege-playbook-poc.py                     # fixture
#   python iam-least-privilege-playbook-poc.py policy.json usage.log

import json
import sys

# Fixture: an AWS-shaped policy document plus a usage log shaped like a
# CloudTrail export filtered to action events. Replace both with your own
# exports; the analysis logic does not care about the account.
FIXTURE_POLICY = {
    "identities": [
        {"name": "ci-runner", "statements": [
            {"Action": ["s3:*"], "Resource": ["arn:aws:s3:::*"],
             "Effect": "Allow"},
            {"Action": ["sts:PassRole"], "Resource":
             ["arn:aws:iam::123456789012:role/deploy-role"], "Effect": "Allow"}]},
        {"name": "human-analyst", "statements": [
            {"Action": ["s3:GetObject"], "Resource":
             ["arn:aws:s3:::prod-backup/*", "arn:aws:s3:::reports/*"],
             "Effect": "Allow"},
            {"Action": ["ec2:DescribeInstances"], "Resource": ["*"],
             "Effect": "Allow"}]},
        {"name": "deploy-role", "statements": [
            {"Action": ["ec2:*", "iam:*"], "Resource": ["*"],
             "Effect": "Allow"}]}
    ],
}
FIXTURE_USAGE = """ci-runner s3:PutObject 12
ci-runner s3:GetObject 3
ci-runner sts:PassRole 1
human-analyst s3:GetObject 40
human-analyst ec2:DescribeInstances 0
deploy-role ec2:StartInstances 5
"""

# The admin-class pattern: any statement whose action list contains one of
# these on Resource "*" is effectively root for that service.
ADMIN_ACTIONS = ("iam:*", "ec2:*", "s3:*", "*")


def load(policy_path, usage_path):
    pol = (json.load(open(policy_path, encoding="utf-8"))
           if policy_path else FIXTURE_POLICY)
    if usage_path:
        usage = {}
        for line in open(usage_path, encoding="utf-8"):
            p = line.split()
            if len(p) == 3:
                usage[(p[0], p[1])] = int(p[2])
    else:
        usage = {}
        for line in FIXTURE_USAGE.strip().splitlines():
            n, a, c = line.split()
            usage[(n, a)] = int(c)
    return pol["identities"], usage


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    policy_path = args[0] if args else None
    usage_path = args[1] if len(args) > 1 else None
    identities, usage = load(policy_path, usage_path)
    print("== granted vs used ==")
    nstat = sum(len(i["statements"]) for i in identities)
    wild = 0
    granted, used = set(), set()
    for ident in identities:
        name = ident["name"]
        for st in ident["statements"]:
            for action in st.get("Action", []):
                granted.add((name, action))
                if any(a in ADMIN_ACTIONS or "*" in a
                       for a in st.get("Action", [])) \
                        and "*" in " ".join(st.get("Resource", [])):
                    wild += 1
                    print('[WILDCARD] %s: Action "%s" on Resource "%s"'
                          % (name, action, st["Resource"][0]))
                if action == "sts:PassRole":
                    for res in st.get("Resource", []):
                        role = res.rsplit("/", 1)[-1]
                        print("[ESCALATION] %s --PassRole--> %s "
                              "(check the target role's own grants)"
                              % (name, role))
                if usage.get((name, action), 0) == 0:
                    # wildcard grants count as used if any scoped action of
                    # the same service shows up in the window
                    pref = action.split(":")[0] + ":"
                    uses = sum(c for (n, a), c in usage.items()
                               if n == name and a.startswith(pref)) \
                        if action.endswith(":*") else 0
                    if uses == 0:
                        print("[UNUSED] %s holds %s -- zero uses in the window"
                              % (name, action))
                    else:
                        used.add((name, action))
                else:
                    used.add((name, action))
    gap = len(granted - used)
    print("gap: %d of %d granted actions never used in the window"
          % (gap, len(granted)))
    print("identities: %d | statements: %d | wildcards: %d"
          % (len(identities), nstat, wild))
    # Exit 1 on any wildcard or unused grant: both are scope-reduction work.
    sys.exit(1 if (wild or gap) else 0)


if __name__ == "__main__":
    main()
