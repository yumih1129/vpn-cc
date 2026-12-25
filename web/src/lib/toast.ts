import { toast as toastManager } from '@/components/ui/toast'

type ToastAction = {
  label: string
  onClick: () => void
}

type ToastData = {
  onManualClose?: () => void
}

type ToastOptions = {
  description?: string
  id?: string
  timeout?: number
  action?: ToastAction
  data?: ToastData
}

function notify(type: string | undefined, title: string, options?: ToastOptions) {
  return toastManager.add({
    title,
    description: options?.description,
    type,
    id: options?.id,
    timeout: options?.timeout,
    actionProps: options?.action
      ? { children: options.action.label, onClick: options.action.onClick }
      : undefined,
    data: options?.data,
  })
}

export const toast = Object.assign(
  (message: string, options?: ToastOptions) => notify(undefined, message, options),
  {
    success: (message: string, options?: ToastOptions) => notify('success', message, options),
    error: (message: string, options?: ToastOptions) => notify('error', message, options),
    warning: (message: string, options?: ToastOptions) => notify('warning', message, options),
    info: (message: string, options?: ToastOptions) => notify('info', message, options),
    loading: (message: string, options?: ToastOptions) => notify('loading', message, options),
    dismiss: (id: string) => toastManager.close(id),
  },
)
