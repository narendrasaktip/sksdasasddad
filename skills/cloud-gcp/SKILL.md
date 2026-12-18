---
name: cloud-gcp
description: "Google Cloud security testing: IAM privilege escalation, GCS bucket exposure, metadata/service-account tokens, Cloud Functions/Run and GKE access, and data access proof."
---

# Cloud GCP Testing

Companion to `cloud-security-audit`, `cloud-aws` and `container-security-testing`. Prove an action that works in the target project — a GCS object read, metadata token, IAM change — not just a config screenshot.

## Phase 1: credentials and identity

- Sources: leaked service-account JSON in repo/artifact/CI, `gcloud auth list`, `$GOOGLE_APPLICATION_CREDENTIALS`, metadata `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token` (header `Metadata-Flavor: Google`), GKE workload identity, Cloud Shell env.
- `gcloud auth activate-service-account --key-file=...`, `gcloud auth list`, `gcloud config list`, `gcloud projects list`; enumerate IAM: `gcloud projects get-iam-policy PROJECT`.
- Note organization/project ID from exposed config/OSINT.

## Phase 2: attack surfaces

- **IAM escalation**: `roles/iam.serviceAccountUser` + `iam.serviceAccounts.actAs` (impersonate SA), `resourceManager` bindings, `setIamPolicy`, `serviceAccountKeys.create`, default compute SA + metadata. Test only benign read/impersonation or a marked role change you can revert.
- **GCS**: `gsutil ls gs://bucket`, `gsutil ls -l`, object read/write; bucket ACL/IAM public; signed URL guessing; domain-restricted sharing.
- **Metadata/SSRF**: GCE metadata token → `gcloud auth activate-service-account --key-file` (or `--access-token-file`), then API calls.
- **Cloud Functions/Run**: unauthenticated invocations (`*.run.app` / `*.cloudfunctions.net`), env leaked in deploy configs, source archive exposure.
- **GKE**: cluster credentials, workload identity token, exposed API server/dashboard, kubeconfig from secrets.
- **Secrets**: Secret Manager access, CI secrets, Terraform state with plaintext creds.

## Phase 3: prove

- Show `gcloud ...`/API call and response (GCS object name/content, metadata token scope, IAM policy change), bound to the authorized project. Do not read unrelated customer data; use test objects or minimal identifiers.
- Revert IAM changes; record any object touched. Evidence: command + response + STS/identity (`gcloud auth list`, project).

## Worker checklist

- [ ] Credential source identified and validated (`gcloud auth list`)
- [ ] Scope/project confirmed before API calls
- [ ] Metadata/SA token used with `Metadata-Flavor: Google` only on in-scope instance
- [ ] Read/reversible actions only; IAM changes reverted
- [ ] `report_finding` only after real data/access proof; evidence bound

## Penetration testing checklist

- [ ] IAM roles + `actAs`/setIamPolicy escalation checked
- [ ] GCS bucket ACL/IAM and objects tested
- [ ] Metadata token / SSRF chain and Cloud Run/Functions tested
- [ ] GKE workload identity/secrets assessed
- [ ] Evidence carries identity, project, API call and response
