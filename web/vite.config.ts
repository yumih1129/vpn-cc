import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

function resolveWebTarget(raw: string) {
  let target: URL
  try {
    target = new URL(raw)
  } catch {
    throw new Error(`VPN_CC_WEB_TARGET 不是有效的 URL：${raw}`)
  }
  const loopback = ['127.0.0.1', 'localhost'].includes(target.hostname)
  if (!loopback || target.protocol !== 'http:') {
    throw new Error('VPN_CC_WEB_TARGET 必须指向本机 IPv4 HTTP 服务（127.0.0.1 或 localhost）')
  }
  if (target.username || target.password || target.pathname !== '/' || target.search || target.hash) {
    throw new Error('VPN_CC_WEB_TARGET 只能包含协议、主机和端口')
  }
  if (target.hostname === 'localhost') target.hostname = '127.0.0.1'
  return target.origin
}

const webTarget = resolveWebTarget(
  process.env.VPN_CC_WEB_TARGET ?? 'http://localhost:7891',
)

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': {
        target: webTarget,
        changeOrigin: true,
        configure: (proxy) => {
          proxy.on('proxyReq', (request) => {
            request.setHeader('Origin', webTarget)
          })
        },
      },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules/')) return undefined
          if (
            id.includes('node_modules/react/') ||
            id.includes('node_modules/react-dom/') ||
            id.includes('node_modules/scheduler/')
          ) {
            return 'react'
          }
          if (
            id.includes('node_modules/@radix-ui/') ||
            id.includes('node_modules/@floating-ui/')
          ) {
            return 'radix'
          }
          if (id.includes('node_modules/lucide-react/')) return 'icons'
          return 'vendor'
        },
      },
    },
  },
})
