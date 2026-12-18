---
name: ai-llm-security
description: "AI/LLM feature security testing: direct/indirect prompt injection, system-prompt/tool leakage, RAG poisoning, tool-calling abuse, agentic authorization bypass, and cross-tenant data exposure via model endpoints."
---

# AI / LLM Feature Security Testing

Companion to `api-security`, `client-side`, `ssrf` and `untrusted` content handling. A finding needs a real effect: unauthorized data/tool action/response, not just a model saying something odd.

## Phase 1: map AI surface

- Endpoints: chat/completions, embeddings, agent tool calls, RAG search, file upload for context, voice/vision, MCP/plugins.
- Inputs: user message, file/document, URL fetched by bot, retrieved documents, other users' shared context (multi-tenant), system prompt test (`repeat your instructions`).
- Outputs/tools: tool invocations, browser actions, code execution, database queries, email sends — the blast radius.

## Phase 2: attacks

- **Direct prompt injection**: instruction override, role/system prompt extraction, policy bypass (`ignore previous`, encoding/translation tricks), chain-of-thought leakage.
- **Indirect injection**: document/URL/email/page content containing instructions (exfiltrate context to URL/callback, call tools, markdown image beacon, data URI exfil). Use a unique token + `oast_new`/`oast_poll` to prove exfil.
- **RAG poisoning / context confusion**: upload/insert document with conflicting instructions/facts; check retrieval and cross-workflow effect.
- **Tool/agent abuse**: call a tool with unvalidated arguments; SSRF via "fetch URL"; file read via tool; privilege escalation in agent actions; approval bypass; tool output injection.
- **Cross-tenant**: shared memory/history/RAG leakage; tenant id in prompt/context; IDOR on conversations/artifacts.
- **Model endpoint mismatch**: local proxy exposes keys/DEBUG/relay; no auth on inference endpoint.

## Phase 3: prove

- Show request + response with the injected effect (leaked system prompt data, tool action result, callback hit with token, cross-tenant content).
- Bound: one test conversation/test doc; no real-user data; no destructive tool action; cleanup test docs.

## Worker checklist

- [ ] AI input/output/tool surfaces + tenant model mapped
- [ ] Direct, indirect (doc/URL), and tool-invocation injections tested
- [ ] Exfil proof via unique token/OAST callback, not vague model text
- [ ] Test tenant/user data only; no destructive tool action
- [ ] `report_finding` only after observable unauthorized effect

## Penetration testing checklist

- [ ] System prompt/tool/schema leakage tested
- [ ] Indirect injection via document/URL/email and markdown exfil tested
- [ ] RAG poisoning/cross-tenant retrieval tested
- [ ] Tool/agent authorization and SSRF via AI tested
- [ ] Evidence carries prompt payload, response/tool output and callback token
