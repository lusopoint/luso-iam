import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  PageHeader,
  StatsCard,
} from '@lusopoint/luso-ui'
import { KeyRound, MonitorSmartphone, ShieldCheck } from 'lucide-react'
import { type ReactNode, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { formatDateTime, relativeTime } from '../../lib/util'
import { accountApi, displayName } from '../api'
import { useAccount } from '../Layout'

const Overview = () => {
  const { me } = useAccount()
  const { user, security } = me
  // the device count is a nice-to-have on this page: if it fails to load
  // the card just says so, the Devices page shows the real error
  const [deviceCount, setDeviceCount] = useState<number | null>(null)
  const [devicesFailed, setDevicesFailed] = useState(false)

  useEffect(() => {
    const ctrl = new AbortController()
    accountApi
      .listSessions(ctrl.signal)
      .then(res => setDeviceCount(res.sessions.length))
      .catch(() => {
        if (!ctrl.signal.aborted) setDevicesFailed(true)
      })
    return () => ctrl.abort()
  }, [])

  const greeting = user.first_name || displayName(user)

  return (
    <>
      <PageHeader
        title={`Hello, ${greeting}`}
        subtitle="Manage your sign-in, security and devices."
      />

      {!security.two_factor_enabled && (
        <Alert
          variant="warning"
          title="Two-factor authentication is off"
          className="mb-6"
        >
          Anyone who learns your password can sign in as you.{' '}
          <Link to="/security" className="font-semibold underline">
            Add a passkey or an authenticator app
          </Link>{' '}
          to protect your account.
        </Alert>
      )}

      <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatsCard
          title="Two-factor"
          value={security.two_factor_enabled ? 'On' : 'Off'}
          description={methodSummary(
            security.webauthn_count,
            security.totp_count,
          )}
          icon={<ShieldCheck size={20} />}
        />
        <StatsCard
          title="Password"
          value={
            security.has_password
              ? relativeTime(security.password_changed_at)
              : 'None'
          }
          description={
            security.has_password
              ? 'Last changed'
              : 'You sign in through an external provider'
          }
          icon={<KeyRound size={20} />}
        />
        <StatsCard
          title="Devices"
          value={deviceCount !== null ? deviceCount : devicesFailed ? '-' : '…'}
          description="Signed in right now"
          icon={<MonitorSmartphone size={20} />}
        />
      </div>

      <Card noHover>
        <CardHeader>
          <CardTitle>Profile</CardTitle>
        </CardHeader>
        <CardContent>
          <dl className="grid grid-cols-[9rem_minmax(0,1fr)] gap-y-3 text-sm">
            <Field label="Name">{profileName(user) || '-'}</Field>
            <Field label="Email">
              {user.email ? (
                <span className="flex flex-wrap items-center gap-2">
                  <span className="truncate">{user.email}</span>
                  {user.email_verified ? (
                    <Badge status="operational" label="verified" />
                  ) : (
                    <Badge status="pending" label="not verified" />
                  )}
                </span>
              ) : (
                '-'
              )}
            </Field>
            <Field label="Username">{user.username || '-'}</Field>
            <Field label="Member since">
              {formatDateTime(user.created_at)}
            </Field>
            <Field label="Last sign-in">
              {formatDateTime(user.last_login_at)}
            </Field>
          </dl>
          <p className="mt-4 text-xs text-on-surface-variant">
            To change these details, contact your administrator.
          </p>
        </CardContent>
      </Card>

      <div className="mt-6 flex flex-wrap gap-2">
        <Link to="/security">
          <Button variant="outline">Security settings</Button>
        </Link>
        <Link to="/devices">
          <Button variant="outline">Manage devices</Button>
        </Link>
      </div>
    </>
  )
}

const Field = ({ label, children }: { label: string; children: ReactNode }) => (
  <>
    <dt className="text-on-surface-variant">{label}</dt>
    <dd className="min-w-0 text-on-surface">{children}</dd>
  </>
)

const profileName = (u: {
  display_name?: string
  first_name?: string
  last_name?: string
}): string =>
  u.display_name || [u.first_name, u.last_name].filter(Boolean).join(' ')

// methodSummary describes the enrolled second factors in a few words
export const methodSummary = (passkeys: number, apps: number): string => {
  const parts: string[] = []
  if (passkeys > 0) {
    parts.push(`${passkeys} passkey${passkeys === 1 ? '' : 's'}`)
  }
  if (apps > 0) {
    parts.push(`${apps} authenticator app${apps === 1 ? '' : 's'}`)
  }
  return parts.length > 0 ? parts.join(', ') : 'No methods added'
}

export default Overview
