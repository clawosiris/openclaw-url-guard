# openclaw-url-guard — deploy instructions (copy/paste)

This is a **security plugin** for OpenClaw that wraps web tools with URL policy enforcement to reduce:
- prompt injection risk from arbitrary websites
- accidental access to internal/private network targets (SSRF)

It provides guarded tools:
- `safe_web_fetch`
- `safe_web_search`

## 1) Install

On the machine running OpenClaw:

```bash
npm install @llnvd/openclaw-url-guard
```

## 2) Configure

Add the plugin to your OpenClaw config (usually `~/.openclaw/config.yaml`).

Minimal allowlist example:

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: allowlist
      allowlist:
        - developer.mozilla.org
        - docs.python.org
        - en.wikipedia.org
        - github.com

      # recommended defaults
      blockPrivateIps: true
      logging:
        verboseErrors: false
```

Optional threat intel checks (URLhaus):

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: allowlist
      allowlist:
        - developer.mozilla.org
        - docs.python.org

      threatFeeds:
        urlhaus: true
        mode: fail-open   # or: fail-closed
```

## 3) Use the guarded tools

Update your agent/toolchain prompts/config to call:
- `safe_web_fetch` instead of `web_fetch`
- `safe_web_search` instead of `web_search`

(Strong recommendation: **disable** raw `web_fetch`/`web_search` for agents that must stay inside policy.)

## 4) Restart OpenClaw

Restart your OpenClaw gateway/service so it reloads plugins.

If you manage OpenClaw as a service, restart it using your normal process.

## 5) Quick self-test

Try fetching a permitted site and a blocked site:

- allowed: `https://docs.python.org/3/`
- blocked: `http://127.0.0.1/` (should be blocked by SSRF protection)

## Example configs

See `./examples/` for ready-to-copy configs:
- `examples/openclaw-config-learning-sites.yaml`
- `examples/openclaw-config-avoid-sites.yaml`
- `examples/openclaw-config-scoring.yaml`
