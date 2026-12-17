import { Button, ErrorState as UIErrorState } from '@lusopoint/luso-ui'
import type { ApiError } from '../lib/api'

export { EmptyState, Loading } from '@lusopoint/luso-ui'

// ErrorState stays local, because what to do about an error is LusoIAM policy
// not a UI concern:
//   - 401 means there is no session, the fix is a trip through CAS. We use
//     `next=` (a first-party same-origin redirect) rather than CAS's
//     `service=` parameter
//   - 403 means the session is valid but can't use the admin console (most
//     often a user who is not an admin). Signing in again would just land
//     here again, so send them to their own account page instead
export const ErrorState = ({ error }: { error: ApiError | Error }) => {
  const status = 'status' in error ? (error as ApiError).status : undefined
  if (status === 401) {
    const next = `${window.location.pathname}${window.location.search}`
    return (
      <UIErrorState
        error={{
          message: error.message || 'Admin session required.',
          status,
        }}
        title="Sign-in required"
        action={
          <Button
            onClick={() => {
              window.location.href = `/cas/login?next=${encodeURIComponent(next)}`
            }}
          >
            Go to sign-in
          </Button>
        }
      />
    )
  }
  if (status === 403) {
    return (
      <UIErrorState
        error={{
          message: error.message || 'Admin privileges required.',
          status,
        }}
        title="No access to the admin console"
        action={
          <Button
            onClick={() => {
              window.location.href = '/account/'
            }}
          >
            Go to your account
          </Button>
        }
      />
    )
  }

  return <UIErrorState error={error} />
}
