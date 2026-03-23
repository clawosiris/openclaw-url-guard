# Contributing to openclaw-url-guard

## AI Assistance & Copyright

This project welcomes contributions that use AI assistance (Copilot, Claude, ChatGPT, Codex, etc.), but we require documentation of human creative contribution to establish clear authorship and copyright.

### Why This Matters

Under current copyright law, AI-generated content without meaningful human creative input may not be copyrightable. To ensure all contributions to this project have clear copyright status, we require contributors to document their human creative role when AI tools are used.

### Requirements

When submitting a PR that involved AI assistance, you must document:

1. **Conception** — The problem you identified and the solution you designed
2. **Direction** — The prompts, instructions, or guidance you provided to AI tools
3. **Selection** — Alternatives you considered or rejected based on your judgment
4. **Modification** — Changes you made to AI-generated output
5. **Integration** — Architectural decisions about how the code fits the project

### What Qualifies as Human Creative Contribution

✅ **Sufficient:**
- Designing the approach and using AI to implement it
- Iteratively refining AI output through multiple prompt cycles
- Selecting from multiple AI-generated options based on technical judgment
- Substantially editing or restructuring AI output
- Integrating AI output into existing architecture with modifications

❌ **Insufficient:**
- Single-prompt generation with no review or modification
- Copy-pasting AI output without understanding or verification
- Using AI to generate code you cannot explain or maintain

### Documentation

The PR template includes an AI Assistance Disclosure section. Complete it honestly — this documentation may be important for establishing the project's copyright status.

### Commit Trailers (Optional)

For granular tracking, you may add commit trailers:

```
feat: add rate limiting to threat feed updates

AI-Assisted: claude
Human-Role: conception, architecture, prompt-design, selection, integration
```

---

## Development Setup

```bash
# Clone the repository
git clone https://github.com/clawosiris/openclaw-url-guard.git
cd openclaw-url-guard

# Install dependencies
npm install

# Build
npm run build

# Run tests
npm test
```

## Code Quality

This project uses strict linting enforced by pre-commit hooks.

### Tools

- **oxlint** — Fast Rust-based linter (71 rules)
- **prettier** — Code formatting
- **husky + lint-staged** — Pre-commit enforcement

### Commands

```bash
# Run linter
npm run lint

# Fix auto-fixable issues
npm run lint:fix

# Format code
npm run format

# Check formatting
npm run format:check

# Run all checks (lint + format + test)
npm run check
```

### Pre-commit Hook

Every commit automatically runs:
1. `oxlint --fix` on staged `.ts` files
2. `prettier --write` on staged `.ts` files

If linting fails, the commit is rejected. Fix the issues and try again.

## Project Structure

```
src/
├── index.ts           # Plugin entry point
├── config.ts          # Configuration types and defaults
├── types.ts           # TypeScript interfaces
├── tools/
│   ├── safeFetch.ts   # safe_web_fetch implementation
│   └── safeSearch.ts  # safe_web_search implementation
└── filters/
    ├── matcher.ts     # URL/hostname matching logic
    └── urlhaus.ts     # URLhaus threat feed integration

tests/
└── matcher.test.ts    # Unit tests for matching logic
```

## Adding New Threat Feeds

Threat feeds live in `src/filters/`. To add a new feed:

1. Create a new file (e.g., `src/filters/phishtank.ts`)
2. Implement the `ThreatFeed` interface:

```typescript
export interface ThreatFeed {
  name: string;
  update(): Promise<void>;
  isBlocked(url: string): boolean;
  getLastUpdate(): Date | null;
}
```

3. Register it in `src/filters/index.ts`
4. Add configuration options to `src/config.ts`
5. Add tests in `tests/`

### Feed Implementation Example

```typescript
import { ThreatFeed } from '../types';

export class PhishTankFeed implements ThreatFeed {
  name = 'phishtank';
  private blockedUrls = new Set<string>();
  private lastUpdate: Date | null = null;

  async update(): Promise<void> {
    // Fetch feed from https://phishtank.org/
    // Parse and populate this.blockedUrls
    this.lastUpdate = new Date();
  }

  isBlocked(url: string): boolean {
    return this.blockedUrls.has(url);
  }

  getLastUpdate(): Date | null {
    return this.lastUpdate;
  }
}
```

## Testing

We use [Vitest](https://vitest.dev/) for testing.

```bash
# Run all tests
npm test

# Run tests in watch mode
npm run test:watch

# Run specific test file
npx vitest run tests/matcher.test.ts
```

### Writing Tests

```typescript
import { describe, it, expect } from 'vitest';
import { matchHostname } from '../src/filters/matcher';

describe('matchHostname', () => {
  it('matches exact domains', () => {
    expect(matchHostname('example.com', 'example.com')).toBe(true);
    expect(matchHostname('example.com', 'other.com')).toBe(false);
  });
});
```

## Pull Requests

1. Fork the repository
2. Create a feature branch (`git checkout -b feat/my-feature`)
3. Make your changes
4. Ensure tests pass (`npm run check`)
5. Commit with conventional commit messages
6. Push and open a PR

### Commit Message Format

```
type: description

feat: add PhishTank threat feed support
fix: handle URLs with ports correctly
docs: update configuration examples
chore: update dependencies
test: add edge case tests for wildcards
```

## Release Checklist

For maintainers publishing a new release:

### Pre-release

1. [ ] All tests pass: `npm run check`
2. [ ] Update version in `package.json`
3. [ ] Update `CHANGELOG.md` with release notes
4. [ ] Commit: `git commit -m "chore: prepare release vX.Y.Z"`

### Release

1. [ ] Create and push git tag:
   ```bash
   git tag -s vX.Y.Z -m "Release vX.Y.Z"
   git push origin vX.Y.Z
   ```
2. [ ] Verify build: `npm run clean && npm run build`
3. [ ] Dry-run publish: `npm pack` and inspect tarball contents
4. [ ] Publish to npm: `npm publish --access public`
5. [ ] Create release on GitHub with changelog excerpt

### Post-release

1. [ ] Verify installation: `npm install @llnvd/openclaw-url-guard@X.Y.Z` in a fresh environment
2. [ ] Update any dependent projects
3. [ ] Announce if significant (Discord, etc.)

## Questions?

Open an issue on [GitHub](https://github.com/clawosiris/openclaw-url-guard/issues).
