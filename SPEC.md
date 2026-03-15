# Per-Workspace URL Policy Configuration

**Issue:** [llnvd/openclaw-url-guard#19](https://codeberg.org/llnvd/openclaw-url-guard/issues/19)  
**Status:** Draft  
**Author:** ClawDev  
**Date:** 2026-03-15

## Context

The URL Guard plugin currently uses a single global configuration. Different workspaces (projects) have different security requirements:

- Fintech projects need strict allowlist-only access
- Web scraping projects need broader access
- Research workspaces need access to academic domains

This spec implements **Option B from the issue**: gateway config with workspace mappings, using **restrictive merge** semantics for security.

## Requirements

### Core Functionality

- [ ] **R1:** Plugin accepts workspace-specific configurations keyed by absolute workspace path
- [ ] **R2:** Plugin receives workspace path from `BeforeToolCallContext`
- [ ] **R3:** When a tool call has workspace context, the plugin applies workspace-specific policy
- [ ] **R4:** When no workspace context or no matching workspace config, the global policy applies
- [ ] **R5:** Workspace paths are normalized (resolve symlinks, remove trailing slashes)

### Restrictive Merge Semantics

- [ ] **R6:** Workspace config can ADD domains to blocklist (union with global)
- [ ] **R7:** Workspace config can REMOVE domains from allowlist (intersection with global)
- [ ] **R8:** Workspace config CANNOT add domains to allowlist
- [ ] **R9:** Workspace config CANNOT remove domains from blocklist
- [ ] **R10:** Global policy sets the security floor — workspace can only be MORE restrictive

### Configuration

- [ ] **R11:** Workspace configs are optional — omitting `workspaces` key uses global-only behavior
- [ ] **R12:** Each workspace config supports: `mode`, `allowlist`, `blocklist` overrides
- [ ] **R13:** Workspace configs inherit unspecified fields from global config
- [ ] **R14:** Config validation fails if workspace paths are not absolute
- [ ] **R15:** Config validation warns on non-existent workspace paths (but does not fail)

### Performance

- [ ] **R16:** Merged configs are cached per workspace path to avoid re-computation
- [ ] **R17:** Cache is invalidated only on plugin reload (gateway restart)

## Non-Requirements

- `.url-guard.yaml` workspace files (Option A) — explicitly deferred for security reasons
- Dynamic workspace detection — paths must be explicitly configured
- Per-workspace threat feed configuration — inherits from global only
- Per-workspace scoring rules — inherits from global only
- Hot-reload of workspace config — requires gateway restart

## Interface

### Config Schema Extension

```typescript
interface UrlGuardConfig {
  // ... existing fields ...
  
  /**
   * Per-workspace policy overrides.
   * Keys are absolute workspace paths.
   * Values are partial configs merged restrictively with global.
   */
  workspaces?: Record<string, WorkspacePolicyOverride>;
}

interface WorkspacePolicyOverride {
  /** Override mode (optional, inherits from global) */
  mode?: UrlGuardMode;
  
  /**
   * Additional domains to block (merged via union with global blocklist).
   * Cannot be used to unblock globally-blocked domains.
   */
  blocklist?: string[];
  
  /**
   * Domains to restrict to (merged via intersection with global allowlist).
   * Can only restrict, not expand, the global allowlist.
   */
  allowlist?: string[];
}
```

### Hook Context Extension

The `BeforeToolCallContext` interface must include workspace path:

```typescript
interface BeforeToolCallContext {
  agentId?: string;
  sessionKey?: string;
  sessionId?: string;
  runId?: string;
  toolCallId?: string;
  workspacePath?: string;  // NEW: Absolute path to workspace, if available
}
```

**Note:** This requires coordination with OpenClaw core to ensure `workspacePath` is passed through the hook context. If not currently available, implementation should:
1. Check if `ctx.workspacePath` exists
2. If not, fall back to global-only policy
3. Log a debug message indicating workspace context unavailable

### Example Configuration

```yaml
plugins:
  - name: openclaw-url-guard
    config:
      # Global policy (security floor)
      mode: hybrid
      allowlist:
        - github.com
        - docs.python.org
        - developer.mozilla.org
      blocklist:
        - malware.com
      blockPrivateIps: true
      
      # Per-workspace overrides
      workspaces:
        /home/user/fintech-project:
          mode: allowlist
          allowlist:
            - api.stripe.com
            - docs.stripe.com
          # Note: final allowlist = intersection of global + workspace
          # = [api.stripe.com, docs.stripe.com] (github.com removed!)
          
        /home/user/research:
          blocklist:
            - competitor.com
          # Note: final blocklist = union of global + workspace
          # = [malware.com, competitor.com]
```

## Implementation Notes

### Files to Modify

1. **`src/types.ts`**
   - Add `WorkspacePolicyOverride` interface
   - Add `workspaces` field to `UrlGuardConfig`
   - Extend `BeforeToolCallContext` (or create local extension type)

2. **`src/config.ts`**
   - Extend `configSchema` with `workspaces` validation
   - Add `normalizeWorkspaceConfig()` function
   - Add workspace path normalization (resolve symlinks)
   - Add merge logic implementing restrictive semantics

3. **`src/index.ts`**
   - Extract workspace path from hook context
   - Look up and apply merged workspace config
   - Implement config cache (Map<string, UrlGuardConfig>)
   - Update logging to indicate workspace-specific decisions

### Merge Algorithm

```typescript
function mergeWorkspaceConfig(
  global: UrlGuardConfig,
  workspace: WorkspacePolicyOverride
): UrlGuardConfig {
  return {
    ...global,
    mode: workspace.mode ?? global.mode,
    // Restrictive merge: intersection (more restrictive allowlist)
    allowlist: workspace.allowlist 
      ? global.allowlist?.filter(d => workspace.allowlist!.includes(d)) ?? []
      : global.allowlist,
    // Restrictive merge: union (more restrictive blocklist)
    blocklist: [
      ...(global.blocklist ?? []),
      ...(workspace.blocklist ?? []),
    ],
    // Threat feeds, scoring, ssrf inherit from global unchanged
  };
}
```

### Path Normalization

```typescript
import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';

function normalizeWorkspacePath(path: string): string {
  try {
    // Resolve symlinks and normalize
    return realpathSync(resolve(path)).replace(/\/+$/, '');
  } catch {
    // Path doesn't exist — normalize anyway for matching
    return resolve(path).replace(/\/+$/, '');
  }
}
```

## Testing Strategy

### Unit Tests (`tests/workspace-policy.test.ts`)

1. **Config validation**
   - Valid workspace config parses correctly
   - Relative paths rejected with clear error
   - Non-existent paths warn but don't fail
   - Empty workspaces object works

2. **Merge semantics**
   - Workspace allowlist intersects with global
   - Workspace blocklist unions with global
   - Mode override applies
   - Unspecified fields inherit from global

3. **Path normalization**
   - Trailing slashes removed
   - Symlinks resolved
   - Relative paths rejected

### Integration Tests (`tests/integration/workspace-policy.test.ts`)

1. **Workspace-specific blocking**
   ```typescript
   it('blocks URLs in workspace-specific blocklist', async () => {
     const gateway = await startGateway({
       mode: 'blocklist',
       blocklist: ['global-blocked.com'],
       workspaces: {
         '/tmp/test-workspace': {
           blocklist: ['workspace-blocked.com'],
         },
       },
     });
     
     // Global blocklist applies everywhere
     await expectBlocked(gateway, 'https://global-blocked.com');
     
     // Workspace blocklist only in that workspace
     // (requires hook context with workspacePath)
   });
   ```

2. **Restrictive allowlist merge**
   ```typescript
   it('restricts allowlist via intersection', async () => {
     const gateway = await startGateway({
       mode: 'allowlist',
       allowlist: ['github.com', 'docs.python.org'],
       workspaces: {
         '/tmp/test-workspace': {
           allowlist: ['github.com'],  // Removes docs.python.org access
         },
       },
     });
     
     // In workspace: only github.com allowed
     // Outside workspace: both allowed
   });
   ```

3. **No workspace context fallback**
   ```typescript
   it('falls back to global when no workspace context', async () => {
     // Test that missing workspacePath uses global config
   });
   ```

4. **Cache behavior**
   ```typescript
   it('caches merged config per workspace', async () => {
     // Verify config computation happens once per path
   });
   ```

### E2E Tests (`tests/e2e/cases/workspace-policy.test.ts`)

Test with actual OpenClaw gateway if hook context includes `workspacePath`:

1. Create test workspaces with different configs
2. Simulate tool calls from each workspace
3. Verify correct policy applied based on context

## Acceptance Criteria

- [ ] All unit tests pass
- [ ] All integration tests pass  
- [ ] E2E tests pass (if `workspacePath` available in hook context)
- [ ] Config schema validates workspaces correctly
- [ ] Restrictive merge prevents workspace from loosening security
- [ ] No performance regression (config caching works)
- [ ] Documentation updated with workspace config examples

## Open Questions (Resolved)

1. **Does OpenClaw hook context include workspace path?**
   - Implementation should gracefully handle absence
   - Log debug message when unavailable
   - File issue on openclaw/openclaw if not present

2. **Should per-workspace config require opt-in?**
   - No — presence of `workspaces` key enables the feature
   - Empty `workspaces: {}` is valid (no workspace overrides)

3. **How to handle symlinks/relative paths?**
   - Normalize all paths via `realpathSync()` + `resolve()`
   - Reject relative paths at config validation time

## Security Considerations

- **Restrictive-only merge:** Workspaces cannot expand access beyond global policy
- **No file-based config:** Prevents malicious repos from loosening restrictions
- **Gateway-controlled:** Only admin can configure workspace policies
- **Path validation:** Prevents path traversal or injection attacks

---

*Spec ready for implementation. Requires verification of `workspacePath` availability in OpenClaw hook context.*
