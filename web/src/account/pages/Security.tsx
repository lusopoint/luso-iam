import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Input,
  PageHeader,
  useToast,
} from '@lusopoint/luso-ui'
import { type FormEvent, useState } from 'react'
import { formatDateTime } from '../../lib/util'
import { accountApi } from '../api'
import { useAccount } from '../Layout'
import { toApiError } from '../States'

const Security = () => {
  const { me } = useAccount()
  const { security } = me

  return (
    <>
      <PageHeader
        title="Security"
        subtitle="Two-factor authentication and your password."
      />
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <TwoFactorCard />
        {security.has_password ? (
          <PasswordCard />
        ) : (
          <Card noHover>
            <CardHeader>
              <CardTitle>Password</CardTitle>
            </CardHeader>
            <CardContent>
              <p className="text-sm text-on-surface-variant">
                You sign in through an external provider, so there is no
                password to change here.
              </p>
            </CardContent>
          </Card>
        )}
      </div>
    </>
  )
}

const TwoFactorCard = () => {
  const { me } = useAccount()
  const s = me.security

  return (
    <Card noHover>
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle>Two-factor authentication</CardTitle>
          {s.two_factor_enabled ? (
            <Badge status="operational" label="on" />
          ) : (
            <Badge status="down" label="off" />
          )}
        </div>
      </CardHeader>
      <CardContent>
        <p className="mb-4 text-sm text-on-surface-variant">
          A second step after your password, so a stolen password alone can't
          get into your account. Passkeys are the easiest and most secure
          option.
        </p>

        <ul className="divide-y divide-border text-sm">
          <MethodRow
            label="Passkeys and security keys"
            value={countLabel(s.webauthn_count, 'added')}
          />
          <MethodRow
            label="Authenticator apps"
            value={countLabel(s.totp_count, 'added')}
          />
          <MethodRow
            label="Backup codes"
            value={countLabel(s.backup_codes_remaining, 'unused')}
          />
        </ul>

        {s.two_factor_enabled && s.backup_codes_remaining === 0 && (
          <Alert variant="info" className="mt-4">
            Generate backup codes so you can still sign in if you lose your
            device.
          </Alert>
        )}

        <div className="mt-6">
          {/* the enrollment ceremonies (passkey prompt, QR code) are
              server-rendered pages: a full navigation, not a client route */}
          <Button
            variant={s.two_factor_enabled ? 'outline' : 'primary'}
            onClick={() => {
              window.location.href = '/mfa/enroll'
            }}
          >
            {s.two_factor_enabled
              ? 'Manage two-factor authentication'
              : 'Set up two-factor authentication'}
          </Button>
        </div>
      </CardContent>
    </Card>
  )
}

const MethodRow = ({ label, value }: { label: string; value: string }) => (
  <li className="flex items-center justify-between gap-4 py-3">
    <span className="font-semibold text-on-surface">{label}</span>
    <span className="text-on-surface-variant">{value}</span>
  </li>
)

const countLabel = (n: number, word: string): string =>
  n > 0 ? `${n} ${word}` : 'None'

const PasswordCard = () => {
  const { me, reload } = useAccount()
  const toast = useToast()
  const min = me.security.min_password_length

  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // client-side checks only give faster feedback, the server enforces them
  const tooShort = next.length > 0 && next.length < min
  const mismatch = confirm.length > 0 && confirm !== next
  const canSubmit =
    current.length > 0 && next.length >= min && confirm === next && !busy

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!canSubmit) return
    setBusy(true)
    setError(null)
    try {
      await accountApi.changePassword(current, next)
      setCurrent('')
      setNext('')
      setConfirm('')
      toast.success(
        'Password changed.',
        'You were signed out on every other device.',
      )
      reload()
    } catch (err) {
      const apiErr = toApiError(err)
      if (apiErr.code === 'sessions_not_revoked') {
        // the password did change: clear the form, but say plainly that the
        // other devices may still be signed in
        setCurrent('')
        setNext('')
        setConfirm('')
        reload()
      }
      setError(apiErr.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card noHover>
      <CardHeader>
        <CardTitle>Password</CardTitle>
      </CardHeader>
      <CardContent>
        <p className="mb-4 text-sm text-on-surface-variant">
          Last changed {formatDateTime(me.security.password_changed_at)}.
          Changing it signs you out on every other device.
        </p>

        <form className="space-y-4" onSubmit={submit} noValidate>
          {error && <Alert variant="error">{error}</Alert>}
          {/* lets password managers file the new password under the right account */}
          <input
            type="text"
            autoComplete="username"
            value={me.user.email || me.user.username || ''}
            readOnly
            hidden
          />
          <Input
            label="Current password"
            type="password"
            autoComplete="current-password"
            required
            value={current}
            onChange={e => setCurrent(e.target.value)}
          />
          <Input
            label="New password"
            type="password"
            autoComplete="new-password"
            required
            placeholder={`At least ${min} characters`}
            value={next}
            onChange={e => setNext(e.target.value)}
            error={tooShort ? `Use at least ${min} characters.` : undefined}
          />
          <Input
            label="Confirm new password"
            type="password"
            autoComplete="new-password"
            required
            value={confirm}
            onChange={e => setConfirm(e.target.value)}
            error={mismatch ? "The passwords don't match." : undefined}
          />
          <Button type="submit" disabled={!canSubmit}>
            {busy ? 'Changing…' : 'Change password'}
          </Button>
        </form>
      </CardContent>
    </Card>
  )
}

export default Security
