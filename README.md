# PrivPath (v3.3)

*3D AWS IAM privilege escalation analyzer*

Finds privilege-escalation paths in AWS IAM data and shows them as an interactive 3D graph. Runs 100% in the browser: nothing leaves your device.

Built with AI assistance. The detection logic is explained below.

## Use it
1. Open `index.html` on any static host (GitHub Pages, Vercel, or `python3 -m http.server`).
2. Tap **Sample** or **AWS Sample**, or upload your own file.
3. Tap a finding to see its attack path glow in 3D. Use **Risky Only** and the search box to focus. Export with **Report** (Markdown) or **JSON**.

### Analyze a real account
```
aws iam get-account-authorization-details > account.json
```
Upload `account.json`. Users, groups, roles, trust policies, and inline and managed policies are converted automatically. A simplified format is also supported (see `samples/sample-iam.json`).

## How detection works
1. `engine/parser.js` builds a graph. An edge A -> B means B trusts A (or trusts the same-account root) and A is allowed `sts:AssumeRole` on B. An unconditional explicit `Deny` always wins. A `Deny` with a `Condition` does not cancel the risk: the finding stays and is marked **Conditional**.
2. `engine/rules.js` runs each rule on every non-admin identity:

| Rule | Idea | ATT&CK |
|---|---|---|
| CREATE_POLICY_VERSION | publish an admin version of a policy | T1098 |
| ATTACH_ADMIN_POLICY | attach or write an admin policy | T1098.003 |
| UPDATE_TRUST_POLICY | add itself to an admin role's trust | T1098 |
| CREATE_ACCESS_KEY | mint keys for any user | T1098.001 |
| UPDATE_LOGIN_PROFILE | reset any user's console password | T1098 |
| PASSROLE_EC2 / PASSROLE_LAMBDA | run compute with an admin role | T1078.004 |
| ASSUME_CHAIN | breadth-first search through role trust to admin | T1078.004 |
| HYBRID_CHAIN | role chain that ends in a direct escalation | T1078.004 |

Each identity gets one finding per rule, even when several admin targets exist.

3. `ui/scene3d.js` draws the graph (Three.js, with a WebGL fallback message). `ui/app.js` handles filters, search, inspector and export.

## Tests
```
node tests/engine.test.js
```

## Limitations (be aware)
Not yet evaluated: the logic inside `Condition` blocks (findings are only flagged `Conditional`), `NotAction`/`NotResource`, permission boundaries, SCPs, session policies, resource-based policies, and cross-account trust. Findings show *possible* paths, not proof of compromise. Three.js loads from a CDN (cdnjs); copy it into the repo to run fully offline.

## Roadmap
Permission boundaries, local Three.js, more rules (S3/KMS/SSM paths), shareable reports.

License: MIT
