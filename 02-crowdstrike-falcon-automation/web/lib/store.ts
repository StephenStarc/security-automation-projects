// -----------------------------------------------------------------------------
// Mock Jira store — the server-side stand-in for Jira. Persists "created"
// tickets in memory (on globalThis so it survives dev hot-reloads) keyed by
// fingerprint. This is what makes de-duplication / idempotency demonstrable:
// run the pipeline twice and the second run comments instead of re-creating.
//
// Flip to real Jira Cloud by setting JIRA_* env vars — see the Python
// reference tool (RealJira) for the REST implementation.
// -----------------------------------------------------------------------------
import type { Ticket } from "./types";

const globalForStore = globalThis as unknown as {
  __jiraStore?: Map<string, Ticket>;
};

export const jiraStore: Map<string, Ticket> =
  globalForStore.__jiraStore ?? new Map<string, Ticket>();

if (!globalForStore.__jiraStore) globalForStore.__jiraStore = jiraStore;

/** Next Jira key, mirroring the Python: SEC-2000, SEC-2001, ... */
export function nextKey(): string {
  return `SEC-${2000 + jiraStore.size}`;
}

export function resetStore(): void {
  jiraStore.clear();
}

/**
 * Seed the store from the client's known tickets. Only used when the server
 * store is empty (e.g. a fresh serverless instance after a cold start) so the
 * de-dup / idempotency demo stays reliable on a deployed link. The warm store
 * always wins — we never clobber comments already accumulated server-side.
 */
export function seedStore(tickets: Ticket[]): void {
  if (jiraStore.size > 0) return;
  for (const t of tickets) {
    if (t?.fingerprint && !jiraStore.has(t.fingerprint)) {
      jiraStore.set(t.fingerprint, { ...t, comments: t.comments ?? [] });
    }
  }
}
