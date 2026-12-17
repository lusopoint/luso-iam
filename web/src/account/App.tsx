import {
  ConfirmProvider,
  Loading,
  PromptProvider,
  ToastProvider,
} from '@lusopoint/luso-ui'
import { useCallback, useEffect, useState } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import PwaUpdater from '../components/PwaUpdater'
import type { ApiError } from '../lib/api'
import { accountApi, type Me } from './api'
import Layout from './Layout'
import Devices from './pages/Devices'
import Overview from './pages/Overview'
import Security from './pages/Security'
import { AccountErrorState, toApiError } from './States'

const App = () => {
  const [me, setMe] = useState<Me | null>(null)
  const [error, setError] = useState<ApiError | null>(null)
  const [version, setVersion] = useState(0)
  const reload = useCallback(() => setVersion(v => v + 1), [])

  useEffect(() => {
    // read so the effect reruns on reload(), the value itself is unused
    void version
    const ctrl = new AbortController()
    accountApi
      .me(ctrl.signal)
      .then(res => {
        setMe(res)
        setError(null)
      })
      .catch(err => {
        if (ctrl.signal.aborted) return
        setError(toApiError(err))
      })
    return () => ctrl.abort()
  }, [version])

  if (error) {
    return (
      <div className="mx-auto grid min-h-screen max-w-lg place-items-center p-6">
        <AccountErrorState error={error} />
      </div>
    )
  }

  if (!me) {
    return (
      <div className="grid min-h-screen place-items-center">
        <Loading label="Loading your account…" />
      </div>
    )
  }

  return (
    <ToastProvider>
      <ConfirmProvider>
        <PromptProvider>
          <Routes>
            <Route element={<Layout me={me} reload={reload} />}>
              <Route index element={<Overview />} />
              <Route path="security" element={<Security />} />
              <Route path="devices" element={<Devices />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
          <PwaUpdater />
        </PromptProvider>
      </ConfirmProvider>
    </ToastProvider>
  )
}

export default App
