import { useEffect, useRef, useState } from 'react'
import { toast } from '@/lib/toast'
import { errorMessage } from '@/lib/format'

export function useAction(
  connected: boolean,
  refresh?: (options?: { silent?: boolean }) => Promise<void>,
) {
  const [busy, setBusy] = useState<string | null>(null)
  const busyRef = useRef<string | null>(null)
  const actionSequence = useRef(0)
  const mountedRef = useRef(true)
  const connectedRef = useRef(connected)
  connectedRef.current = connected

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      actionSequence.current += 1
    }
  }, [])

  async function run<T>(
    key: string,
    action: () => Promise<T>,
    options: { silentSuccess?: boolean } = {},
  ): Promise<T | undefined> {
    if (busyRef.current !== null || !mountedRef.current) return undefined
    const actionId = ++actionSequence.current
    busyRef.current = key
    setBusy(key)
    try {
      const result = await action()
      if (!mountedRef.current || actionId !== actionSequence.current) return undefined
      if (!connectedRef.current) {
        if (!options.silentSuccess) {
          const data = result as unknown as
            | { message?: string; messages?: string[]; job?: { message?: string } }
            | undefined
          const messages = Array.isArray(data?.messages)
            ? data.messages.filter(Boolean).join('；')
            : ''
          const message = data?.message ?? (messages || data?.job?.message)
          if (message) toast.success(message)
        }
      }
      if (refresh) void refresh({ silent: true })
      return result
    } catch (error) {
      if (mountedRef.current && actionId === actionSequence.current) {
        toast.error(errorMessage(error))
      }
      return undefined
    } finally {
      if (mountedRef.current && actionId === actionSequence.current) {
        if (busyRef.current === key) busyRef.current = null
        setBusy((current) => (current === key ? null : current))
      }
    }
  }

  return { busy, run, setBusy }
}

export function useConcurrentActions(
  connected: boolean,
  refresh?: (options?: { silent?: boolean }) => Promise<void>,
) {
  const [busyKeys, setBusyKeys] = useState<Record<string, boolean>>({})
  const busyRef = useRef<Set<string>>(new Set())
  const mountedRef = useRef(true)
  const connectedRef = useRef(connected)
  connectedRef.current = connected

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  function isBusy(key: string) {
    return Boolean(busyKeys[key])
  }

  async function run<T>(
    key: string,
    action: () => Promise<T>,
    options: { silentSuccess?: boolean } = {},
  ): Promise<T | undefined> {
    if (busyRef.current.has(key) || !mountedRef.current) return undefined
    busyRef.current.add(key)
    setBusyKeys((current) => ({ ...current, [key]: true }))
    try {
      const result = await action()
      if (!mountedRef.current) return undefined
      if (!connectedRef.current) {
        if (!options.silentSuccess) {
          const data = result as unknown as
            | { message?: string; messages?: string[]; job?: { message?: string } }
            | undefined
          const messages = Array.isArray(data?.messages)
            ? data.messages.filter(Boolean).join('；')
            : ''
          const message = data?.message ?? (messages || data?.job?.message)
          if (message) toast.success(message)
        }
      }
      if (refresh) void refresh({ silent: true })
      return result
    } catch (error) {
      if (mountedRef.current) {
        toast.error(errorMessage(error))
      }
      return undefined
    } finally {
      busyRef.current.delete(key)
      if (mountedRef.current) {
        setBusyKeys((current) => {
          if (!current[key]) return current
          const next = { ...current }
          delete next[key]
          return next
        })
      }
    }
  }

  return { busyKeys, isBusy, run }
}
