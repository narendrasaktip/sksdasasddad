---
name: supply-chain
description: "Software supply chain testing: dependency confusion, typosquatting/malicious packages (npm/PyPI/gem), lockfile/registry abuse, build artifact/CI poisoning, and proof with a controlled package/installation."
---

# Supply Chain Security Testing

Companion to `ci-cd-secrets`, `third-party-code-review` and `codeaudit`. A finding requires a controlled package/artifact that actually gets resolved/installed by the target's pipeline or app — not just an unused name.

## Phase 1: enumerate the supply chain

- Manifests/lockfiles: `package.json`, `package-lock.json`, `yarn.lock`, `requirements.txt`, `pyproject.toml`, `Gemfile.lock`, `go.sum`, `composer.lock`, Maven/Gradle, Dockerfiles.
- Private registry names and scopes (`@company/...`), internal package names, version pins/ranges, install scripts (`postinstall`, `setup.py`), CI workflows (`.github/workflows`, `.gitlab-ci.yml`).
- Exposed repos/artifacts/source maps; CI token leaks (see `ci-cd-secrets`).

## Phase 2: test the realistic classes

- **Dependency confusion**: private package names published on public registry with a higher version; test only against your own controlled namespace and never execute malicious code in production — use a benign marker (callback to `oast_new` / file log) as proof of resolution/install.
- **Typosquatting/combosquatting**: similar names to internal packages; check whether an install resolves the public one.
- **Lockfile abuse**: lockfile with missing integrity/resolved to wrong registry, registry URL override (`.npmrc`, `pip.conf`, `requirements --index-url`), git/URL dependency to a commit you control.
- **Build artifact poisoning**: CI publishes artifacts to a registry/bucket readable/writable; overwrite a test artifact only if authorized and record it.
- **Install hooks**: `postinstall`/`setup.py` execution in CI; prove with a harmless callback; never run destructive payloads.
- **Version range/update**: app auto-updates from a package feed; check signature/integrity verification missing.

## Phase 3: prove

- Show the manifest/lockfile/CI config, the resolution/install trace (log or callback hit), and the bounded effect (marker/controlled file) — no real damage.
- Bound: one marker package, one CI run (if approved), clean up/unpublish where allowed; never push malicious packages to real registries/users.

## Worker checklist

- [ ] Manifests, lockfiles, registries, CI config enumerated
- [ ] Benign marker package/callback used; no malicious payload
- [ ] Resolution/install proven by log/callback
- [ ] Scope: only target's own packages/namespace; no public registry abuse
- [ ] `report_finding` only after resolution/install evidence; traffic/repro bound

## Penetration testing checklist

- [ ] Private/public registry confusion and typosquatting checked
- [ ] Lockfile/registry override and integrity gaps tested
- [ ] Install hooks / build artifact poisoning assessed
- [ ] CI run/approval respected; provenance of marker recorded
- [ ] Evidence carries manifest/CI config + resolution proof
