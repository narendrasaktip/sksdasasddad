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
4. **Repeated need → create on server + report it**: call `create_custom_tool` (or `create_skill`/`update_skill_file` for a skill) so the tool is usable in this install — server changes are local only and never git-pushed. Then call `propose_extension` (create_skill/create_custom_tool also auto-write a report) with kind=skill|tool, name, motivation, evidence, full draft and test_result: the report lands in the task's `proposals/` dir + a proposal fact so the operator can review and send it to a developer before any manual git commit. Draft must be complete and evidence concrete.
5. **Still missing / install blocked**: record an inferred fact naming the missing tool + the block, and call `ask_operator` with one copy-pastable command if the operator can install it. Do not loop retrying.

## Worker install ladder (read-only rootfs; `/tmp` is noexec)

```bash
# Python package (PYTHONPATH=/workspace/.pylibs is already set)
pip3 install --break-system-packages --target /workspace/.pylibs <pkg>

# Node package (npm_config_prefix=/workspace/.tools → bin on PATH)
npm install -g <pkg>
# If -g reports permission denied, pin the writable prefix explicitly:
npm install --prefix /workspace/.tools <pkg>
export PATH="/workspace/.tools/node_modules/.bin:/workspace/.tools/bin:$PATH"
export NODE_PATH="/workspace/.tools/node_modules${NODE_PATH:+:$NODE_PATH}"

# Static binary
curl -sL <url> -o /workspace/.tools/bin/<name> && chmod +x /workspace/.tools/bin/<name>

# Debian package with no pip/npm equivalent (apt-get install cannot write /usr)
cd /tmp && apt-get download <pkg> && dpkg -x <pkg>*.deb /workspace/.tools
```

- `apt-get install`, `pip install` without `--target`, writing `/usr` or `/tmp/<bin>` → fail (EROFS / noexec). Never install into `/tmp`.
- For browser automation use bundled Playwright/Chromium or the shared browser; do not install `patchright` into the read-only rootfs.
- Install downloads go through the task egress proxy/allowlist; if PyPI/npm/GitHub is not in scope the download fails — that is an environmental block (ask_operator, one command), not a reason to retry 10 times.
- After installing, run `<tool> --version` / `-h` and record it; if a flag is unknown, `-h` once before guessing.
- A custom tool registered from a worker/planner writes its script under the server data dir; the script runs with the executor's rights inside the task workspace, so it must not assume root or paste raw secrets into the command line.

## Planner/worker contract — local create + review report

- Planner/worker create skills/tools on the local server (`create_skill`, `update_skill_file`, `create_custom_tool`, `update_custom_tool`) — local only, never pushed to git automatically.
- Every creation produces a review report: `propose_extension` writes `<data>/tasks/<id>/proposals/<date>-<kind>-<name>.md` + a `subtype=proposal` fact; `create_skill` and `create_custom_tool` also auto-write a report file and return its path. Draft must be self-contained (SKILL.md text, or tool spec with key/description/kind/agents/schema/exec) with evidence and test_result.
- Operator reviews the report, sends it to a developer/AI, then manually commits/pushes git.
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
