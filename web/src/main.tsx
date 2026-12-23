import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import { initToken } from './lib/api'
import './index.css'

try {
  initToken()
} catch {}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
