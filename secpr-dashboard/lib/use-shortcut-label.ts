'use client'

import { useSyncExternalStore } from 'react'

// Platform never changes during a session, so there is nothing to subscribe to.
const noopSubscribe = () => () => {}

const getSnapshot = () =>
  /Mac/i.test(navigator.platform || navigator.userAgent) ? '⌘K' : 'Ctrl K'

// The server can't know the platform; rendering 'Ctrl K' there and letting the
// client snapshot correct it after hydration is exactly what
// useSyncExternalStore's third argument is for — and it avoids the
// setState-in-effect that the previous useState + useEffect version needed.
const getServerSnapshot = () => 'Ctrl K'

export function useShortcutLabel(): string {
  return useSyncExternalStore(noopSubscribe, getSnapshot, getServerSnapshot)
}
