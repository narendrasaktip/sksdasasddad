---
name: cloud-aws
description: "AWS security testing: IAM policy privilege escalation, S3 bucket exposure, EC2/ECS/Lambda metadata credentials, instance profile abuse, and cloud data access proof."
---

# Cloud AWS Testing

Companion to `cloud-security-audit`. A finding needs real access to data or an escalated role in the target account — a public bucket listing or an exposed key is proven when an action actually succeeds.

## Phase 1: enumerate what you have

- Credentials/misconfig given or leaked: access key, session token, SSRF-reached metadata (`169.254.169.254`, IMDSv1/v2), public S3/GCS buckets, exposed `.env`/CI secrets
- `aws sts get-caller-identity`, `aws iam get-user`, attached policies (`list-attached-user-policies`, `list-user-policies`)
- Check `~/.aws/credentials`, environment variables, EC2/ECS task role, Lambda env vars

## Phase 2: attack

- **IAM privilege escalation**: `iam:PassRole` + `ec2:RunInstances`/`lambda:CreateFunction`, `iam:CreatePolicyVersion`, `iam:AttachUserPolicy`, `sts:AssumeRole` chains — enumerate via policy read; test a single benign escalation (own role change) first
- **S3**: `s3 ls s3://bucket`, `s3 cp` object read/write, ACL and bucket policy misconfig; check public listing/read/write on in-scope buckets
- **Metadata**: `curl http://169.254.169.254/latest/meta-data/iam/security-credentials/` (IMDSv1) — if SSRF exists, chain it
- **Lambda/ECS**: env vars, task role creds, function URL/resource policy
- **Keys**: leaked secrets in repos/buckets/CI — validate with STS before reporting

## Phase 3: prove

- Show the caller identity, the succeeding API call and its output (data list/read, changed policy/role)
- Bound data access to what the goal needs; do not modify/delete resources; restore any permissions you changed

## Worker checklist

- [ ] Caller identity + attached policies enumerated first
- [ ] Escalation path verified from policy read before attempting
- [ ] Metadata/credential path confirmed against actual STS identity
- [ ] Read/write actions limited to test objects; reversible
- [ ] `report_finding` only after real data read or role escalation succeeded

## Penetration testing checklist

- [ ] Credential sources enumerated (env, files, metadata, CI, buckets)
- [ ] IAM escalation primitives checked against the attached policies
- [ ] S3/Storage ACL, bucket policy, object exposure tested
- [ ] IMDSv1/v2 and SSRF chaining tested where applicable
- [ ] Evidence carries STS identity, API call and returned data
