'use client'

import { useCallback, useSyncExternalStore } from 'react'

const SUBS_KEY = 'secpr_subs_v1'

// ── Shared external store ─────────────────────────────────────────────────────
// Every component previously held its own useState copy of the subscription
// list, so toggling a repo in the GitHub view left the repos view and the
// notification panel showing stale state until they happened to remount.
// A single module-level store keeps all consumers in sync, and
// useSyncExternalStore reads it without a setState-in-effect on mount.

let subs: string[] = []
const listeners = new Set<() => void>()

function read(): string[] {
  if (typeof window === 'undefined') return []
  try {
    const parsed: unknown = JSON.parse(localStorage.getItem(SUBS_KEY) || '[]')
    return Array.isArray(parsed) ? parsed.filter((r): r is string => typeof r === 'string') : []
  } catch { return [] }
}

// Hydrate once at module load on the client so the first snapshot is correct.
if (typeof window !== 'undefined') subs = read()

function emit() {
  for (const l of listeners) l()
}

function write(next: string[]) {
  subs = next
  try { localStorage.setItem(SUBS_KEY, JSON.stringify(next)) } catch { /* quota / private mode */ }
  emit()
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  // Keep other tabs in sync too.
  const onStorage = (e: StorageEvent) => {
    if (e.key === SUBS_KEY) { subs = read(); emit() }
  }
  window.addEventListener('storage', onStorage)
  return () => {
    listeners.delete(listener)
    window.removeEventListener('storage', onStorage)
  }
}

// getSnapshot must return a stable reference between changes, or
// useSyncExternalStore loops forever — hence returning the cached array itself.
const EMPTY: string[] = []
const getSnapshot = () => subs
const getServerSnapshot = (): string[] => EMPTY

// ── Hook ──────────────────────────────────────────────────────────────────────

export function useSubscriptions() {
  const current = useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot)

  const toggle = useCallback((repo: string) => {
    write(subs.includes(repo) ? subs.filter(r => r !== repo) : [...subs, repo])
  }, [])

  const remove = useCallback((repo: string) => {
    write(subs.filter(r => r !== repo))
  }, [])

  const isSubscribed = useCallback(
    (repo: string) => current.includes(repo),
    [current],
  )

  return { subs: current, toggle, remove, isSubscribed }
}

// Pure helper — safe to call outside React (e.g. from page.tsx useEffect)
export const getSubscriptions = (): string[] => subs
