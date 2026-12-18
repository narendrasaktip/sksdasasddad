---
name: mass-assignment
description: "Mass assignment / over-posting testing: hidden or privileged JSON/form fields accepted by an API (role, isAdmin, price, balance, owner_id), framework auto-binding, and privilege/data-integrity proof."
---

# Mass Assignment

Companion to `api-security` and `business-logic`. A finding needs an observable state change (role/privilege granted, price/balance changed, another user's field set) — a field echoed back without effect is not proof.

## Phase 1: map the writable object

- Read create/update/register/profile endpoints (PATCH/PUT/POST) and the response model; find fields the UI does not send
- Look for framework signals: Rails `permit` gaps, Laravel `$fillable`/`$guarded`, Django `ModelForm` fields, Spring `@ModelAttribute`, Go struct binding without allowlist, Node spread/Object.assign
- Collect field names from GET responses of other roles/objects: `role`, `roles`, `is_admin`, `isAdmin`, `verified`, `email_verified`, `price`, `amount`, `balance`, `owner_id`, `user_id`, `tenant_id`, `status`, `permissions`, `quota`

## Phase 2: probe

- Add one field at a time to your own update request; read back via GET / another session to confirm the stored value changed
- Escalation ladder: role/privilege field → owner change (cross-user write) → price/balance/amount → workflow status (approve/paid) → quota/limit
- Nested/array forms: `roles:["admin"]`, `user:{role:"admin"}`, `profile.is_admin:true`
- Try both JSON body and form-encoded; some frameworks bind only one

## Phase 3: prove

- Show the request with the injected field, the 200 response, and the read-back showing the changed state / new access
- Cross-entity: change at most the smallest test object; restore if possible; record touched object ids

## Worker checklist

- [ ] Baseline object fields recorded before the first probe
- [ ] One field at a time; read-back confirms the stored change
- [ ] Privilege escalation ladder attempted in order
- [ ] Cross-entity write tested on at most three own/test objects
- [ ] `report_finding` only after the state change or new access is observed

## Penetration testing checklist

- [ ] Create/update/register/profile endpoints enumerated from the API surface
- [ ] Hidden field names harvested from responses of other roles
- [ ] JSON and form-encoded binding both tried
- [ ] Impact measured (admin role, price/balance change, cross-tenant write)
- [ ] Evidence carries request, response, and read-back state
