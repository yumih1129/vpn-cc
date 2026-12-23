import { useState } from 'react'
import { toast } from 'sonner'
import { errorMessage } from '@/lib/format'

export function useAction(connected: boolean) {
  const [busy, setBusy] = useState<string | null>(null)

  async function run<T>(
    key: string,
    action: () => Promise<T>,
    options: { silentSuccess?: boolean } = {},
  ): Promise<T | undefined> {
    setBusy(key)
    try {
      const result = await action()
      if (!connected && !options.silentSuccess) {
        const message = (result as { message?: string } | undefined)?.message
        if (message) toast.success(message)
      }
      return result
    } catch (error) {
      toast.error(errorMessage(error))
      return undefined
    } finally {
      setBusy((current) => (current === key ? null : current))
    }
  }

  return { busy, run, setBusy }
}
