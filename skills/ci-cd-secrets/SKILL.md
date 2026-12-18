---
name: ci-cd-secrets
description: "CI/CD and repository secret exposure testing: GitHub Actions/GitLab CI tokens, .git/.env exposure, workflow injection, and credential validation proof."
---

# CI/CD & Repository Secrets

Companion to `exposed-config` and `third-party-code-review`. A finding requires a real secret validated against the service it belongs to (or a workflow injection that runs) — an unvalidated token-shaped string is an inferred fact.

## Phase 1: discover exposure

- Exposed files: `.git/` dump (`/.git/config`, `/.git/HEAD`, git-dumper), `.env`, `.npmrc`, `.docker/config.json`, `.aws/credentials`, CI logs/artifacts
- Repos/packages: GitHub/GitLab search for org/domain, CI config files (`workflow.yml`, `.gitlab-ci.yml`), commit history for removed secrets
- Endpoints: build artifacts, source maps, debug endpoints, backup zips, public S3/GCS buckets

## Phase 2: attack

- **Workflow injection**: untrusted input in `run:` (PR title, issue body), `pull_request_target` with checkout of head, `script:` injection in GitLab — only test on an authorized repo/fork
- **Token leakage**: `GITHUB_TOKEN`/CI env vars in logs, artifact contents, `TLS`/`HTTP` calls to your listener from CI jobs
- **`.git` exposure**: reconstruct the repo with `git-dumper`/manual object fetch; read config/remotes/commits for creds
- **Validate leaked secrets**: call the matching API minimally (read-only) to confirm identity/scope; never use destructive actions

## Phase 3: prove

- Show the exposed artifact/URL, the secret's validation response (e.g. identity/scope), and bounded impact
- Do not exfiltrate more than needed; redact secrets in the final report

## Worker checklist

- [ ] Exposed paths/repos enumerated within scope
- [ ] Secrets validated read-only against their service before reporting
- [ ] CI workflow injection tested only on authorized repo/fork
- [ ] Impact bounded; no destructive API calls
- [ ] `report_finding` only after a secret validates or injection executes

## Penetration testing checklist

- [ ] `.git`, `.env`, CI configs, artifacts and source maps checked
- [ ] Repo/org search for secrets + commit history reviewed
- [ ] Workflow injection vectors tested where in scope
- [ ] Leaked token validated with least-privilege call
- [ ] Evidence carries artifact URL, validation call and response
