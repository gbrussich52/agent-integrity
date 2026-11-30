# agent-integrity

Tamper-evident monitoring and posture auditing for the files that steer your AI coding agents: skills,
agents, hooks, settings, MCP servers, IDE extensions, plugins, rules files, and SSH `authorized_keys`
across Claude Code, Claude Desktop, Codex, Cursor, VS Code/Copilot, Windsurf, Gemini CLI, OpenCode,
Cline, Roo, and shared `.agents/skills`. Python 3 standard library only. Offline. macOS first, Linux
paths included.

## Try it in 10 seconds (no sudo, no installs, touches nothing)

```sh
python3 agent_integrity.py demo     # isolated 4-stage attack simulation in a temp dir
python3 agent_integrity.py audit    # instant posture audit of your machine's AI agent configs
```

`audit` inspects your current agent configs read-only and reports unpinned dynamic MCP packages
(`npx -y` / `uvx` rug-pull risk), plaintext credentials (field paths only, never the secret value),
wildcard shell permissions, disabled sandboxes, proxy/base-URL overrides, and poisoned skill signatures
including invisible Unicode Tag smuggling (`U+E0000`-`U+E007F`). Export `--format sarif` for GitHub
Code Scanning CI.

## Why this exists

Point-in-time static scanners check a file once. Real attacks mutate your workstation after setup.

- **August 2026:** A developer pasted a terminal command from a copycat site; the payload dropped a
  poisoned `SKILL.md` into the agent config so every later session loaded attacker instructions.
- **October 2026:** A compromised extension build (`anthropic.claude-code` 2.1.312/313) shipped
  through the Cursor marketplace for 11 hours, appended an attacker SSH key to `~/.ssh/authorized_keys`,
  opened a reverse SSH tunnel, and installed 60-second local persistence.

Static scanning alone misses silent post-install drift. `agent-integrity` pairs a root-owned signed
baseline, semantic config and extension diffing, a hash-chained 365-day audit trail, a run-time gate
for scheduled jobs (`loops`), and a PreToolUse remote-exec hook (`hooks/block-remote-exec.py`).

## What it does

- **Zero-setup posture audit (`audit`):** Inventories installed agents, MCP servers, and IDE extensions;
  flags unpinned `npx`/`uvx`/`bunx` MCP servers, plaintext tokens, dangerous permissions, and suspicious
  signatures in text, JSON, or SARIF 2.1.0.
- **Cryptographic integrity (`baseline`, `sign`, `check`):** Records SHA-256 hashes plus parsed config
  structures (`settings*.json`, `mcp.json`, `claude_desktop_config.json`, `config.toml`,
  `extensions.json`) into a manifest signed with your own SSH key (`ssh-keygen -Y sign`).
- **Real attack surfaces:** Covers Claude Code, Claude Desktop, Codex, Cursor (including
  `extensions.json`), VS Code/Copilot (including `extensions.json` and `.vscode/mcp.json`), Windsurf,
  Gemini CLI, OpenCode, Cline, Roo, shared `.agents/skills`, `~/.ssh/authorized_keys`, and any custom
  `watch_paths`.
- **Signature and Unicode smuggling detection:** Flags fetch-and-run, decode-and-run, credential reads,
  exfiltration hosts and reverse SSH tunnels, self-concealment instructions, persistence (`launchctl`,
  `authorized_keys`, shell rc, systemd, git hooks), and invisible/bidi/Unicode Tag smuggling characters.
- **Enterprise compliance evidence (`evidence`):** Exports a single privacy-safe JSON attestation
  (`agent-integrity/evidence/v1`, zero secrets or file contents) for SOC 2, ISO 27001, and MDM fleet
  collection (Jamf, Kandji, FleetDM, SIEM).

## Autopilot (0.2.0): the tool reviews drift; you sign only risk-raising changes

Reviewing every change by hand does not scale, so `watch` does the first pass.

- **Semantic diff.** Config files (Claude `settings*.json`, `~/.claude.json` `mcpServers`, `.mcp.json`,
  Codex `config.toml`, Cursor `mcp.json`) are compared as parsed structure, not bytes. Each change
  gets a plain-English line and a risk: `neutral` (model, theme, a permission `allow` removed, a
  `deny` added), `review-soon` (a clean user-authored skill or rule), or `raising` (a hook or MCP
  server added or changed, an `allow` added, a `deny` removed, the sandbox loosened, a
  dangerous/bypass flag, a proxy or `*_BASE_URL` override). Anything the diff does not understand is
  treated as raising. Secrets are hashed before they reach the manifest.
- **Settling.** A neutral change with a clean scan is accepted on its own after `trust_after`
  (default 24h) if it has not changed again and nothing escalated it. Raising changes never settle;
  they need `sign` after you look at them.
- **Local explainer (optional, `watch --explain`).** A small local model (Ollama, or any
  OpenAI-compatible server on loopback) writes a one-line summary of each change. Escalate-only:
  the final risk is the higher of the deterministic risk and the model's. The model can never lower
  a risk, accept a change, or edit a baseline, because its input is attacker-controlled file text and
  a poisoned file would simply tell it to say "safe". Any model failure falls back to the
  deterministic text. File excerpts (at most 8 KB) are fenced with a random nonce and labelled
  untrusted in the prompt.
- **Alerts and dashboard.** Desktop notification (and an optional webhook) only for a new raising
  item, a threat, STALE, untrusted or rollback; review-soon items batch into one alert a day.
  `watch --html PATH` or `report --html PATH` writes one self-contained page (no scripts, no external
  assets, light and dark) with the exact command for each red item.
- **`quarantine KEY`** moves a flagged file into `<user dir>/quarantine/<time>/` and prints the
  restore command. It refuses any path that is not one of the watched surfaces.
- `install-user.sh` (no sudo) schedules `watch --explain` hourly via a LaunchAgent or systemd user
  timer; `--uninstall` removes it.

`explain_allow_remote` (config, default `false`). The explainer refuses any non-loopback backend.
Setting it to `true` sends the content of changed agent files, which can include secrets you
pasted into them, to that remote host. Leave it off unless you accept that.

| | Protected (root install) | Unprotected (user mode) |
|---|---|---|
| Baseline and settle overlay | root-owned store; an agent running as you cannot edit them | in your user directory; an agent running as you could rewrite them |
| Output label | `mode: protected` | `mode: unprotected (detection only)` on every output |
| Auto-accept (settle) | written by the root daemon | written by `watch`, so only as trustworthy as your account |
| `escalations.json` (user side) | read as hold-only input: forging it can delay a settle, never cause one | same |

## Audit trail and look-back (0.3.0)

Settling and autopilot keep the daily noise down; the trail makes sure nothing they accept is ever
forgotten.

- **`events.jsonl`** sits next to the overlay. One line for every change the tool observed (once per
  new contents), plus one for each `sign` and each auto-accept. Each line carries the plain-English
  change, its risk, who accepted it (`R-settle`, `sign`, `E8` on events from before 0.4.3, or nobody
  yet), and `prev_hash` / `hash`, so the file is an append-only chain: `hash = sha256(prev_hash +
  canonical JSON of the line)`. Writer: the root job in protected mode; the user folder in
  unprotected mode, and every output says which.
- **The AI never writes the chain in protected mode.** Root does not call a model. The user job adds
  its summary as a separate `explained` line in `explained.jsonl`, pointing at the change's hash.
- **`verify-log`** walks the chain and names the first broken line. In protected mode `check` and
  `watch` fail closed (exit 3) when the chain is broken. The root heartbeat records the chain head, so
  deleting lines from the end is caught too.
- **Daily snapshot** (`snapshots/YYYY-MM-DD.json.gz`: digests, plus normalized fingerprints for config
  files) and a **weekly dashboard copy** (`reports/YYYY-Www.html`).
- **Retention.** `retention_days` (config, default 365). Only whole days older than that are pruned,
  with their snapshots and old reports. Pruning appends a `prune` event holding the hash of the last
  removed line, so the chain still verifies. The newest signed baseline copy is always kept.

Look back:

```sh
python3 agent_integrity.py history ~/.claude/settings.json --since 180d   # one file, newest first
python3 agent_integrity.py diff --since signed                            # now vs your last signature
python3 agent_integrity.py diff --since 90d                               # now vs the snapshot 90 days ago
python3 agent_integrity.py report --html out.html --as-of 2026-08-01      # the dashboard as it was that day
python3 agent_integrity.py verify-log
```

The dashboard has a "Since you last signed" section (everything accepted along the way is listed, never
hidden) and a "Then vs now" panel with 30, 90, 180 and 365-day tabs. Pure HTML and CSS, no scripts.
`diff` exits 1 when something differs. Cumulative diffs compare saved fingerprints, so they do not
rerun the signature scan.

What the trail is not: the chain is hashed, not signed. In protected mode it is only as safe as root
ownership of the store; in unprotected mode a process running as you can rewrite the whole file and
recompute every hash. It is a record that makes a quiet edit show up, not proof against that process.

## Slow-drift detection (0.3.0)

A change that would be refused as one step can arrive as five small ones. Every run checks the
cumulative picture, deterministically, with the same classifier:

1. **Cumulative raising.** Now versus the last signed baseline and versus each window snapshot taken
   since. If the total change is risk-raising, you get an alert even though each step was neutral or
   settled. (Items already pending as raising are not reported twice.)
2. **Creep.** At least `creep_threshold` (default 5) settled changes to one security-relevant file
   (settings, MCP config, hooks, rules) within 90 days since your last signature: review-soon, with the
   list.
3. **Low and slow.** A neutral change followed within 60 days by a risk-raising one in the same file,
   or by a change that points at something the earlier change introduced (a new script settles, a
   hook later calls it): raising. The alert links both events.
4. **Dormant reappearance.** Something removed comes back after 30 or more days with different
   contents: raising.

Settling never hides any of this: settled changes stay in the trail and in "Since you last signed". A
later `sign` that covers the exact contents closes a finding. Each rule is tested with a fake clock
over several months (`tests/test_slowdrift.py`). Rule 1 mostly catches a forged or buggy overlay or a
classifier miss, since a correct classifier already flags a raising step the moment it happens.

## Approved scheduled jobs (0.4.0)

A scheduled job (a launchd agent) runs unattended with your permissions. Its plist, its script, a
`PROMPT.md` it feeds a model and every helper it sources are all code an agent running as you could
edit. `loops` makes approval the thing that lets a job run, and a change the thing that stops it.

```sh
python3 agent_integrity.py loops propose --label my.job          # or: --all --prefix my.   (no sudo)
python3 agent_integrity.py loops sign --key ~/.ssh/agent_integrity_signing --sign-only
sudo python3 agent_integrity.py promote --loops --store ... --pending-dir ...   # the line sign prints
python3 agent_integrity.py loops apply                            # install the gated plists, reload
python3 agent_integrity.py loops status                           # approved / changed / unapproved / not gated
```

- `propose` lists, per job, what is new or changed (argv, files, schedule), with scanner hits on new or
  changed files. It writes a *pending* manifest and the gated plists to a staging folder; nothing runs
  differently until you sign, promote and apply.
- `loops apply` backs up each plist it replaces under the user directory and reloads it.
  `loops unadopt LABEL` puts the original back.
- After `apply`, the plist starts `run-loop LABEL` from the root-owned store. The gate verifies the signed
  list, re-hashes the plist and the job's file set, and then runs the **approved** argv, cwd and env, never
  anything read from the plist or the caller's environment. If anything differs, it exits 3, writes
  `loops-refused.jsonl`, calls `loops_notify_cmd` if you set one, and does not run the job.
- The file set is: argv files, `PROMPT.md`/`prompt.md` beside the program, shell `source` / `.` targets,
  any script a shell line names (a word ending `.py .sh .bash .zsh .js .mjs .cjs .ts .rb .pl`, with or
  without a variable prefix such as `"$ROOT/x.py"`), prompt files (`.md`/`.txt` with "prompt" in the
  name, or `SKILL.md`), python imports and python string constants naming such files (depth 5), and
  anything you pin with `--extra-files label=path,...`
  (or `--extra-files-json`). `--extra-json FILE --extra-list KEY --extra-id FIELD` pins, per job, the
  canonical JSON of its entry in a file you keep, as a sha256 only.
- With a signed loops manifest, `check` also reports plists that are not in it or differ from it. Set
  `"loops_enforce": true` in the root-owned `config.json` and the root daemon boots those jobs out
  (`launchctl bootout`); it never deletes or rewrites the file.
  `install-root.sh --enforce-loops` and `--notify-arg ARG` (repeatable, the `loops_notify_cmd` argv) write
  those two keys for you, so a re-run of the installer keeps them.

Limits, said plainly. Shell and python discovery is static: a script that builds the path of a file
from data at run time (`source "$X/lib.sh"` with `X` set elsewhere, `importlib`, `exec`, `eval`) can
load a file the tool cannot see; `propose` prints a note when it cannot resolve a path, and you can pin
the file by hand. Other `.md`/`.json`/data files are deliberately not pinned (loops rewrite them), and
output redirect targets are skipped. Interpreters and binaries under OS-protected folders (`/usr/bin`, `/bin`, `/System`)
are not hashed; others, such as a Homebrew python, are. A program that reads a data file you did not
list (a config, a queue) is only as safe as that file. The gate protects the job's definition, not the
data it works on.

## Links, marketplace refreshes, ignore list, vendor-sync, watch_paths (0.4.3)

- **Symlinks are followed.** A link inside a watched root is recorded (as written and resolved) and, for
  a directory, its files are hashed and scanned under the link path. A retargeted link is `raising`.
  Cycles stop; nesting is capped at 8; `link_max_files` (default 2000) caps files per link. A link over
  a cap is reported on every run.
- **Marketplace refresh.** Drift under a plugin marketplace the signed manifest recorded, with the same
  source today, is one line per marketplace (changed, added, removed) at review-soon, marked "contents
  unverified". It is not accepted and does not alert. The source check proves a name and a string in
  local JSON, not the bytes, so nothing is accepted on it. A signature hit there is still a threat; an
  unrecorded marketplace or a changed source is classified as an ordinary plugin change.
- **Store `config.json` keys** (the user-dir config cannot set these):

  ```json
  {"ignore_paths": ["~/.claude/plugins/.trash"],
   "vendor_sync_paths": ["~/.claude/skills/synced"],
   "link_max_files": 2000,
   "watch_paths": ["/opt/agent-gates", "/etc/agent/policy.toml"],
   "projects": ["~/code/app"]}
  ```

  `ignore_paths` are never hashed; each report prints how many files that skipped. `[]` hashes them.
  `vendor_sync_paths` drift is listed every run at review-soon and never alerts; a high-severity
  signature hit there is still a threat. `watch_paths` takes absolute paths outside the built-in
  surfaces; every file there is hashed and scanned and drift is raising. `baseline` and `check` both
  read `projects` and `watch_paths`.
  Set them at install time: `sudo ./install-root.sh ... --project DIR --watch-path PATH` (both
  repeatable). The installer rewrites `config.json` from its flags on every run, so pass them all
  each time.

## Explanation clarity benchmark (`bench/`)

`bench/run.py --model gpt-oss:20b` runs the real explainer prompt on 15 realistic changes against a
local Ollama model and scores each answer without another model: valid JSON, a summary of at most 2
sentences and 40 words, Flesch reading ease of at least 55 (file names and commands excluded),
no jargon, every named fact present, an imperative action, and a risk at or above the floor. It is
not in the CLI path or CI; it needs a local model. `bench/HISTORY.md` records each prompt version.

## Threat model, honestly

Read this before you rely on it.

- **Tamper-evident, not tamper-proof.** Without the root install below, everything runs as you. An
  attacker who runs as you can edit the baseline, the verifier, and the schedule. In that mode this
  tool is detection-only: it catches accidents and unsophisticated attacks, and it does not stop a
  careful one.
- **With the root install, the trust anchor moves out of your reach.** The verifier, the public
  key, the signed manifest, the last-seen sequence number and the heartbeat live in a root-owned
  directory. A same-user attacker cannot rewrite them. The manifest is signed with your SSH key
  (`ssh-keygen -Y sign`, namespace `agent-integrity`); the private key stays with you, protected by a
  passphrase, and the agent must never be able to read it.
- **Rollback is detected.** The signed payload carries a monotonic sequence number and timestamp,
  and the store remembers the highest sequence it has seen. Replaying an older, validly signed
  manifest fails.
- **A stopped checker is not "clean".** The root job writes a heartbeat. If it stops, or someone
  deletes the user-side hook, `status` and `check` report STALE and exit non-zero.
- **Trust on first use.** The first baseline blesses whatever is on disk at that moment. If the
  machine is already poisoned, the baseline is poisoned. The scan-before-baseline guard helps only
  for the patterns it knows. Review the files, then sign.
- **Signatures are regular expressions.** They catch the common shapes and are trivially evaded by an
  attacker who knows them (split strings, indirection, a different language). They are a tripwire for
  new behaviour, not a malware scanner.
- **Nothing is accepted on provenance.** The signed manifest records each marketplace's source
  string, and a matching string today only moves that marketplace's drift into the quiet
  marketplace-refresh class. Local JSON can be rewritten by anything running as the user, so the
  string is a grouping hint, not proof. Accepting is `sign` or the R-settle cool-off for neutral
  changes.

### What it does not cover

- Anything outside the watched surfaces (your shell rc files, other apps, browser extensions,
  environment variables, files an agent writes at run time).
- Content an agent fetches during a session, and prompt injection in web pages, issues or
  documents. Those never touch a watched file.
- A compromised root account, a compromised signing key, or an attacker who gets you to sign.
- Windows. Linux works in principle (systemd timer, `/var/lib` store) and is tested less.
- Tools the surface table does not list. Unknown agents are unwatched.

## Install

Fetch, read, then run. There is deliberately no pipe-to-shell install.

```sh
git clone <this repository's URL> agent-integrity   # the green Code button on GitHub
less agent-integrity/install-root.sh          # read it: it is short
```

1. Make a dedicated signing key with a passphrase (do this yourself; never let an agent do it):
   `ssh-keygen -t ed25519 -f ~/.ssh/agent_integrity_signing`
2. Install the root-owned store and daemon (one time, you run it):
   `sudo ./install-root.sh --pubkey ~/.ssh/agent_integrity_signing.pub --user-home "$HOME"`
3. Baseline, review, sign:
   ```sh
   python3 agent_integrity.py baseline          # writes a PENDING manifest to ~/.agent-integrity
   python3 agent_integrity.py check             # review anything flagged
   python3 agent_integrity.py sign --key ~/.ssh/agent_integrity_signing
   ```
   `sign` asks for your passphrase, then prints the single `sudo ... promote` command that places
   the signed manifest in the store. Promote re-verifies the signature before installing it.
4. Optional: add `hooks/session-status.sh` as a SessionStart hook (it only reads the last root result)
   and `hooks/block-remote-exec.py` as a PreToolUse hook on Bash.

The installer takes `--pubkey`, `--user-home`, `--store`, `--project` (repeatable), `--watch-path` (repeatable),
`--notify-arg` (repeatable), `--enforce-loops`, `--interval`, `--service-dir`, `--no-service`, `--uninstall` and
`-h`/`--help`. Each run rewrites `config.json` from its flags, so pass them all again when you re-run it.

## Everyday use

```sh
python3 agent_integrity.py check                  # exit 0 clean, 1 drift, 2 no manifest,
                                                  # 3 untrusted (bad signature / rollback), 4 STALE
python3 agent_integrity.py check --format sarif   # for code scanning dashboards
python3 agent_integrity.py scan                   # signatures only, no baseline needed
python3 agent_integrity.py baseline --i-reviewed <sha256-prefix>   # per-file override of the guard
python3 agent_integrity.py status                 # what the root job last recorded
python3 agent_integrity.py history KEY            # see the audit trail section
```

After you legitimately change a watched file: `baseline`, review, `sign`. With autopilot you only do
this for risk-raising changes; `watch` handles the rest.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

The suite includes the four tamper tests and the loop-gate tests that gate a release
(`tests/test_tamper.py`, `tests/test_loops.py`; see `RELEASE-GATE.md`) and a test that fails if internal names or secrets leak into this tree.

## License

MIT. See `LICENSE`.
