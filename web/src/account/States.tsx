import { Button, ErrorState as UIErrorState } from '@lusopoint/luso-ui'
import { ApiError } from '../lib/api'

// toApiError normalises anything a fetch can throw into an ApiError
export const toApiError = (err: unknown): ApiError =>
  err instanceof ApiError
    ? err
    : new ApiError({
        type: 'about:blank',
        title: 'Network error',
        status: 0,
        detail: String(err),
      })

// AccountErrorState turns the account API's errors into the next step:
//   - 401: no session, sign in and come back to this page (`next=` is a
//     first-party redirect, see safeNext in internal/api/cas)
//   - 403 mfa_enrollment_required: FORCE_MFA is on and the user has no
//     second factor yet, the enrollment pages are server-rendered
export const AccountErrorState = ({ error }: { error: ApiError | Error }) => {
  const status = error instanceof ApiError ? error.status : undefined
  const code = error instanceof ApiError ? error.code : undefined

  if (status === 401) {
    const next = `${window.location.pathname}${window.location.search}`
    return (
      <UIErrorState
        error={{ message: error.message || 'Sign-in required.', status }}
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

  if (status === 403 && code === 'mfa_enrollment_required') {
    return (
      <UIErrorState
        error={{ message: error.message, status }}
        title="Two-factor authentication required"
        action={
          <Button
            onClick={() => {
              window.location.href = '/mfa/enroll?required=1'
            }}
          >
            Set up two-factor authentication
          </Button>
        }
      />
    )
  }

  return <UIErrorState error={error} />
}
