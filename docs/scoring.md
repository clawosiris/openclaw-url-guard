# Trust Scoring

Trust scoring provides fine-grained URL filtering based on numeric scores, as an **additional layer** on top of policy (allowlist/blocklist).

> **Important:** Policy (allowlist/blocklist) is **always enforced first**. Scoring is applied only to URLs that pass the policy check. A blocked URL cannot bypass policy with a high score.

## Score Range

Scores range from `+10` (high trust) to `-10` (forbidden).

- `+10` to `+7`: Trusted
- `+6` to `+3`: Preferred
- `+2` to `-2`: Neutral
- `-3` to `-6`: Suspicious
- `-7` to `-9`: Risky
- `-10`: Forbidden

## Category Behavior

- Trusted: always allow and skip threat feed checks.
- Preferred: allow and still check threat feeds.
- Neutral: default for unknown domains.
- Suspicious: allow, and warn when logging is enabled.
- Risky: blocked by default (`minScore: -6`).
- Forbidden: always blocked unless a custom `minScore` is lower than `-10` (not supported by schema).

## Layering Rules

When scoring is enabled, score resolution is layered in this order:

1. Static scoring rules (`scoring.rules`)
2. Threat feed signals (`scoring.feedScores`)
3. Default score (`scoring.defaultScore`)

The final score is compared against `scoring.minScore`.

- `finalScore >= minScore`: allow
- `finalScore < minScore`: block

## Threat Feed Score Mapping

Default mappings:

- URLhaus `online`: `-10`
- URLhaus `offline`: `-7`
- Spamhaus DBL `botnet_cc`: `-10`
- Spamhaus DBL `phishing_domain`: `-10`
- Spamhaus DBL `spammer_domain`: `-8`
- Spamhaus DBL `abused_legit_*`: `-6`
- Spamhaus DBL `abused_redirector`: `-4`

## Example Configuration

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: allowlist
      threatFeeds:
        urlhaus: true
        mode: fail-open
      scoring:
        enabled: true
        defaultScore: 0
        minScore: -6
        rules:
          - domain: github.com
            score: 8
            reason: trusted engineering source
          - domain: "*.newly-registered.example"
            score: -5
            reason: elevated risk
```

## Tool Behavior

Both tools enforce policy **before** scoring:

1. Check `isAllowed()` against allowlist/blocklist — if blocked, return immediately
2. If scoring enabled, calculate score and apply `minScore` threshold
3. If threat feeds enabled, apply feed signals to score

### `safe_web_fetch`

- Enforces policy (allowlist/blocklist) first
- Uses scoring engine when enabled
- Includes `score` and `scoreSources` on blocked responses
- Warns for suspicious allowed results (`-3` to `-6`)
- Applies SSRF protections (DNS validation, redirect validation)

### `safe_web_search`

- Invokes native `web_search` first
- Filters results: each result URL is checked against policy, then scoring
- Warns for suspicious allowed results when logging is enabled
