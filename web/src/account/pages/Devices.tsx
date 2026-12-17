import {
  Badge,
  Button,
  Card,
  EmptyState,
  Loading,
  PageHeader,
  useConfirm,
  useToast,
} from '@lusopoint/luso-ui'
import { Monitor, Smartphone } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import type { ApiError } from '../../lib/api'
import { formatDateTime, relativeTime } from '../../lib/util'
import { type AccountSession, accountApi } from '../api'
import { AccountErrorState, toApiError } from '../States'

const Devices = () => {
  const toast = useToast()
  const confirm = useConfirm()
  const [sessions, setSessions] = useState<AccountSession[] | null>(null)
  const [error, setError] = useState<ApiError | null>(null)
  const [busy, setBusy] = useState<string | null>(null)

  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      const res = await accountApi.listSessions(signal)
      setSessions(res.sessions)
      setError(null)
    } catch (err) {
      if (signal?.aborted) return
      setError(toApiError(err))
    }
  }, [])

  useEffect(() => {
    const ctrl = new AbortController()
    load(ctrl.signal)
    return () => ctrl.abort()
  }, [load])

  const others = sessions?.filter(s => !s.current) ?? []

  const signOut = async (s: AccountSession) => {
    const ok = await confirm({
      title: `Sign out ${s.device}?`,
      message: 'That device will have to sign in again.',
      confirmLabel: 'Sign out',
      danger: true,
    })
    if (!ok) return
    setBusy(s.id)
    try {
      await accountApi.revokeSession(s.id)
      toast.success(`${s.device} was signed out.`)
    } catch (err) {
      toast.error('Could not sign out that device.', toApiError(err).message)
    } finally {
      // refresh either way (a 404 means it was already gone), and keep the
      // buttons disabled until it lands so an older list can't overwrite a newer one
      await load()
      setBusy(null)
    }
  }

  const signOutOthers = async () => {
    const ok = await confirm({
      title: 'Sign out of all other devices?',
      message: `${others.length} other device${others.length === 1 ? '' : 's'} will have to sign in again. This device stays signed in.`,
      confirmLabel: 'Sign out',
      danger: true,
    })
    if (!ok) return
    setBusy('others')
    try {
      const res = await accountApi.revokeOtherSessions()
      toast.success(
        `Signed out of ${res.revoked} other device${res.revoked === 1 ? '' : 's'}.`,
      )
    } catch (err) {
      toast.error('Could not sign out other devices.', toApiError(err).message)
    } finally {
      await load()
      setBusy(null)
    }
  }

  return (
    <>
      <PageHeader
        title="Devices"
        subtitle="Where you're signed in to LusoIAM. Sign out anything you don't recognise, then change your password."
        actions={
          <Button
            variant="outline"
            disabled={others.length === 0 || busy !== null}
            onClick={signOutOthers}
          >
            Sign out of all other devices
          </Button>
        }
      />

      {error ? (
        <AccountErrorState error={error} />
      ) : sessions === null ? (
        <Loading label="Loading devices…" />
      ) : sessions.length === 0 ? (
        <EmptyState title="No active sessions" />
      ) : (
        <Card noHover className="overflow-hidden">
          <ul className="divide-y divide-border">
            {sessions.map(s => (
              <li
                key={s.id}
                className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="flex min-w-0 items-start gap-3">
                  <span className="mt-0.5 text-on-surface-variant">
                    {isMobile(s.device) ? (
                      <Smartphone size={20} />
                    ) : (
                      <Monitor size={20} />
                    )}
                  </span>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className="font-semibold text-on-surface"
                        title={s.user_agent || ''}
                      >
                        {s.device}
                      </span>
                      {s.current && (
                        <Badge status="operational" label="this device" />
                      )}
                      {s.mfa && <Badge status="pending" label="two-factor" />}
                    </div>
                    <div className="mt-1 text-xs text-on-surface-variant">
                      {s.ip_address && <>{s.ip_address} · </>}
                      active {relativeTime(s.last_seen_at)} · signed in{' '}
                      {formatDateTime(s.created_at)}
                    </div>
                  </div>
                </div>
                {!s.current && (
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={busy !== null}
                    onClick={() => signOut(s)}
                  >
                    {busy === s.id ? 'Signing out…' : 'Sign out'}
                  </Button>
                )}
              </li>
            ))}
          </ul>
        </Card>
      )}
    </>
  )
}

// device labels come from describeUserAgent in internal/api/account
const isMobile = (device: string): boolean => /\b(iOS|Android)$/.test(device)

export default Devices
