---
name: custom-tools
description: "Invoke skill when the platform lacks a tool the engagement needs: decide whether to use an existing binary, install into the writable worker tree, write a script, or register a persistent custom tool; covers the read-only rootfs install ladder and the create_custom_tool / update_custom_tool contract."
---

# Custom Tooling & Runtime Installation

Companion to `api-recon`, `codeaudit` and `third-party-code-review`. A missing tool is a decision, not a dead end: reuse existing first, install per task second, register a persistent custom tool only when the need recurs.

## Decision ladder (first that holds)

1. **Already in the image**: `command -v <tool>` / `nuclei -l` / `python3 -c "import X"`. The worker healthcheck lists the shipped tools (nmap, nuclei, httpx, ffuf, dalfox, sqlmap, metasploit, bbot, chromium/playwright, ghidra client, ...).
2. **One-off script**: write it in `/workspace` with Write/Bash and run it — enough for a single intent; no registration needed.
3. **Install for this task**: see the rootfs install ladder below. Installed files live in `/workspace/.tools` / `/workspace/.pylibs` and are visible to every later Bash call in this task only.
4. **Repeated need → report-only proposal**: call `propose_extension` (kind=skill or kind=tool, name, motivation, evidence, full draft, test_result), NOT create_skill/create_custom_tool. Those direct-create tools are disabled for planner/worker in report-only mode; the proposal is written to the task's `proposals/` report + a proposal fact, and an operator reviews it before a developer merges a real skill/tool. Draft must be complete (SKILL.md text or tool spec with schema/exec) and evidence concrete.
5. **Still missing / install blocked**: record an inferred fact naming the missing tool + the block, and call `ask_operator` with one copy-pastable command if the operator can install it. Do not loop retrying.

## Worker install ladder (read-only rootfs; `/tmp` is noexec)

```bash
# Python package (PYTHONPATH=/workspace/.pylibs is already set)
pip3 install --break-system-packages --target /workspace/.pylibs <pkg>

# Node package (npm_config_prefix=/workspace/.tools → bin on PATH)
npm install -g <pkg>

# Static binary
curl -sL <url> -o /workspace/.tools/bin/<name> && chmod +x /workspace/.tools/bin/<name>

# Debian package with no pip/npm equivalent (apt-get install cannot write /usr)
cd /tmp && apt-get download <pkg> && dpkg -x <pkg>*.deb /workspace/.tools
```

- `apt-get install`, `pip install` without `--target`, writing `/usr` or `/tmp/<bin>` → fail (EROFS / noexec). Never install into `/tmp`.
- Install downloads go through the task egress proxy/allowlist; if PyPI/npm/GitHub is not in scope the download fails — that is an environmental block (ask_operator, one command), not a reason to retry 10 times.
- After installing, run `<tool> --version` / `-h` and record it; if a flag is unknown, `-h` once before guessing.
- A custom tool registered from a worker/planner writes its script under the server data dir; the script runs with the executor's rights inside the task workspace, so it must not assume root or paste raw secrets into the command line.

## Planner/worker contract — report-only proposals

- Planner and worker call `propose_extension` for a missing skill/tool. It writes `<data>/tasks/<id>/proposals/<date>-<kind>-<name>.md` and a `subtype=proposal` fact; it does NOT create an active skill or custom tool.
- The draft must be self-contained: kind=skill → complete SKILL.md (frontmatter name/description + phases + bypass ladder + checklists); kind=tool → key, description, kind, agents, parameter schema, exec. Include evidence (commands/output/miss count) and test_result (what was and was not verified).
- Operator reviews the proposal report, hands it to a developer/AI, and only then a human merges the skill/tool and pushes git. Do not ask for direct activation from the agent run.

## Worker checklist

- [ ] `command -v` / import check before assuming a tool is missing
- [ ] Correct install ladder used (target `/workspace/.pylibs` or `/workspace/.tools`, never `/tmp`)
- [ ] One-off script preferred over registration for single-use needs
- [ ] Registered custom tool tested once; schema non-empty; no embedded secrets
- [ ] Install network failure treated as environmental → ask_operator one command, no retry loop

## Penetration testing checklist

- [ ] Tool provenance noted (existing/installed/script/custom registered)
- [ ] Installed tool version recorded; behavior verified
- [ ] Registered tool reproducible across tasks (persistent) and scoped to right agents
- [ ] Secrets never stored in custom tool body/schema defaults
- [ ] Block recorded as fact if hardware/network prevents installation
