import { createRequest } from '../lib/api'

const request = createRequest('/account/v1')

export interface AccountUser {
  id: string
  email?: string
  username?: string
  display_name?: string
  first_name?: string
  last_name?: string
  email_verified: boolean
  is_admin: boolean
  last_login_at?: string
  created_at: string
}

export interface AccountSecurity {
  two_factor_enabled: boolean
  totp_count: number
  webauthn_count: number
  backup_codes_remaining: number
  // false for users who only sign in through an upstream provider
  has_password: boolean
  password_changed_at?: string
  min_password_length: number
}

export interface Me {
  user: AccountUser
  security: AccountSecurity
}

export interface AccountSession {
  id: string
  // a short label derived from the user agent, e.g. "Firefox on Linux"
  device: string
  user_agent?: string
  ip_address?: string
  created_at: string
  last_seen_at: string
  expires_at: string
  // the session making the request, always listed first
  current: boolean
  // established with a second factor
  mfa: boolean
}

export const accountApi = {
  me: (signal?: AbortSignal) => request<Me>('/me', { signal }),
  listSessions: (signal?: AbortSignal) =>
    request<{ sessions: AccountSession[] }>('/sessions', { signal }),
  revokeSession: (id: string) =>
    request<void>(`/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  revokeOtherSessions: () =>
    request<{ revoked: number }>('/sessions/revoke-others', { method: 'POST' }),
  changePassword: (currentPassword: string, newPassword: string) =>
    request<void>('/password', {
      method: 'POST',
      body: { current_password: currentPassword, new_password: newPassword },
    }),
}

// displayName picks the friendliest name the account has
export const displayName = (u: AccountUser): string => {
  const full = [u.first_name, u.last_name].filter(Boolean).join(' ')
  return u.display_name || full || u.email || u.username || u.id
}
