# Contributing to openclaw-url-guard

## Development Setup

```bash
# Clone the repository
git clone https://codeberg.org/llnvd/openclaw-url-guard.git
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
5. [ ] Create release on Codeberg with changelog excerpt

### Post-release

1. [ ] Verify installation: `npm install @llnvd/openclaw-url-guard@X.Y.Z` in a fresh environment
2. [ ] Update any dependent projects
3. [ ] Announce if significant (Discord, etc.)

## Questions?

Open an issue on [Codeberg](https://codeberg.org/llnvd/openclaw-url-guard/issues).
