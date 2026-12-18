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
4. **Persistent custom tool**: only when the procedure repeats across intents/tasks — call `create_custom_tool` (or `update_custom_tool` to fix one). Tool kinds: `shell` (bash declaration), `command` (argv with parameter schema), `script` (python/shell with schema), `http` (native request with schema). Validate the schema and run the tool once before declaring done; never embed live credentials/secrets in the tool body.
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

## Planner contract (create/update persistent tools and skills)

- `planner` can call `create_skill` / `update_skill_file` to write a reusable SKILL.md + scripts under `/app/skills` (persistent across tasks). Use this when a procedure repeats or a skill miss recurs.
- With `create_custom_tool` bound, `planner` can register a tool the image lacks: give a stable `key` (lowercase letters/digits/underscore, starts with a letter), `description`, `kind`, `agents`, the parameter `schema`, and `exec`. A placeholder/masked secret in `exec` is refused — enter it fresh.
- `update_custom_tool` updates an existing non-system key; never edit a built-in system tool.
- Verify the registered tool once (call it / test a dry-run) and record the result in a fact; otherwise it is a dead tool.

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
