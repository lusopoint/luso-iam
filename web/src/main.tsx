import { Loading, ThemeProvider } from '@lusopoint/luso-ui'
import { lazy, StrictMode, Suspense } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import './styles.css'

// one installable app at /account/ (internal/api/spa) holds two parts:
//   - /account/admin/... the admin console, for administrators
//   - /account/...       the account pages, for every user
const ADMIN_BASE = '/account/admin'
const ACCOUNT_BASE = '/account'

const AdminApp = lazy(() => import('./App'))
const AccountApp = lazy(() => import('./account/App'))

const path = window.location.pathname
const isAdmin = path === ADMIN_BASE || path.startsWith(`${ADMIN_BASE}/`)

const root = document.getElementById('root')
if (!root) {
  throw new Error('Missing #root element in index.html')
}

createRoot(root).render(
  <StrictMode>
    <ThemeProvider defaultColorTheme="sapphire" storageKey="iam">
      <BrowserRouter basename={isAdmin ? ADMIN_BASE : ACCOUNT_BASE}>
        <Suspense
          fallback={
            <div className="grid min-h-screen place-items-center">
              <Loading label="Loading…" />
            </div>
          }
        >
          {isAdmin ? <AdminApp /> : <AccountApp />}
        </Suspense>
      </BrowserRouter>
    </ThemeProvider>
  </StrictMode>,
)
