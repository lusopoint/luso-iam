// Passkey sign-in on the login page (internal/api/cas/templates/login.html)
// needs /static/webauthn.js loaded first for b64uToBytes / bytesToB64u

const passkeyLogin = () => {
  const group = document.getElementById('passkey-group')
  const btn = document.getElementById('passkey-btn')
  const status = document.getElementById('wa-status')
  const form = document.querySelector('form[action="/cas/login"]')
  if (!group || !form || !window.PublicKeyCredential || !navigator.credentials)
    return

  const field = name => form.querySelector(`input[name="${name}"]`)
  const email = field('email')
  // the CSRF middleware accepts the form's token in the X-CSRF-Token header
  const csrf = field('_csrf')?.value ?? ''

  // the sign-in goes where the password form would: same service / next /
  // rd / renew as the form's hidden fields
  const params = new URLSearchParams()
  for (const name of ['service', 'next', 'rd', 'renew']) {
    const input = field(name)
    if (input) params.set(name, input.value)
  }
  const query = params.toString()
  const finishURL = `/cas/login/passkey/finish${query ? `?${query}` : ''}`

  // the challenge is fetched before the tap, Safari refuses to open the
  // passkey prompt when a network request sits between the tap and the
  // prompt. The server keeps a challenge for 5 minutes, renew it before
  const MAX_AGE = 4 * 60 * 1000
  let opts = null
  let fetchedAt = 0
  let busy = false
  let autofill = null // AbortController of the pending autofill request
  let preparing = null // the one in-flight loadOptions promise, or null

  const fresh = () => opts !== null && Date.now() - fetchedAt < MAX_AGE

  // one challenge fetch at a time: the initial refresh, a button click and
  // autofill all share the same in-flight request, so the server issues one
  // challenge and sets one cookie. Two concurrent /begin calls could let a
  // late response overwrite the cookie under an assertion already started
  // with an earlier challenge, and finish would then reject a valid assertion
  const loadOptions = () => {
    if (!preparing) {
      preparing = (async () => {
        try {
          const resp = await fetch('/cas/login/passkey/begin', {
            method: 'POST',
            headers: { 'X-CSRF-Token': csrf },
          })
          if (!resp.ok)
            throw new Error('Passkey sign-in is not available right now.')
          const o = await resp.json()
          o.publicKey.challenge = b64uToBytes(o.publicKey.challenge)
          for (const c of o.publicKey.allowCredentials ?? [])
            c.id = b64uToBytes(c.id)
          opts = o
          fetchedAt = Date.now()
        } finally {
          preparing = null
        }
      })()
    }
    return preparing
  }

  const bytes = buf => bytesToB64u(new Uint8Array(buf))

  const encode = cred => ({
    id: cred.id,
    rawId: bytes(cred.rawId),
    type: cred.type,
    response: {
      authenticatorData: bytes(cred.response.authenticatorData),
      clientDataJSON: bytes(cred.response.clientDataJSON),
      signature: bytes(cred.response.signature),
      userHandle: cred.response.userHandle
        ? bytes(cred.response.userHandle)
        : null,
    },
  })

  const finish = async cred => {
    busy = true
    btn.disabled = true
    status.classList.remove('error')
    status.textContent = 'Signing you in…'
    // a challenge is good for one attempt, the next one needs a new one
    opts = null
    const resp = await fetch(finishURL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify(encode(cred)),
    })
    if (!resp.ok) {
      const problem = await resp.json().catch(() => ({}))
      throw new Error(
        problem.detail ||
        'Could not sign in with your passkey. Please try again.',
      )
    }
    const data = await resp.json()
    window.location.assign(data.redirect || '/')
  }

  const stopAutofill = () => {
    autofill?.abort()
    autofill = null
  }

  // passkeys offered in the email field's suggestions (conditional UI)
  const startAutofill = async () => {
    // never run background autofill during an active assertion
    if (busy || autofill) return
    if (!(await PublicKeyCredential.isConditionalMediationAvailable?.())) return
    try {
      if (!fresh()) await loadOptions()
    } catch {
      return // the button still works, it fetches its own challenge
    }
    const controller = new AbortController()
    autofill = controller
    let cred
    try {
      cred = await navigator.credentials.get({
        publicKey: opts.publicKey,
        mediation: 'conditional',
        signal: controller.signal,
      })
    } catch (err) {
      // aborted on purpose (the button took over, the challenge was
      // renewed) or refused by the browser: no retry, that would loop
      // without the user doing anything. The button still works
      if (autofill === controller) autofill = null
      if (!controller.signal.aborted)
        console.debug('passkey autofill unavailable:', err)
      return
    }
    autofill = null
    try {
      await finish(cred)
    } catch (err) {
      showError(err)
    }
  }

  // enable the button only once a challenge is ready
  const afterPrepare = () => {
    if (!busy) btn.disabled = false
    startAutofill()
  }

  const refresh = () => {
    stopAutofill()
    opts = null
    loadOptions()
      .catch(() => { })
      .finally(afterPrepare)
  }

  // a sign-in attempt failed (the user tapped or picked a passkey), so
  // show why and get a new challenge for the next attempt
  const showError = err => {
    busy = false
    btn.disabled = false
    status.classList.add('error')
    status.textContent =
      err?.name === 'NotAllowedError'
        ? 'Passkey sign-in was cancelled or timed out.'
        : err?.message || 'Passkey sign-in failed.'
    refresh()
  }

  btn.addEventListener('click', async () => {
    // only one passkey request may be pending, the button replaces autofill
    stopAutofill()
    busy = true
    btn.disabled = true
    status.classList.remove('error')
    status.textContent = "Follow your browser's prompts…"
    try {
      if (!fresh()) await loadOptions()
      const cred = await navigator.credentials.get({
        publicKey: opts.publicKey,
      })
      await finish(cred)
    } catch (err) {
      showError(err)
    }
  })

  // keep the challenge fresh while the page sits open, so a tap never waits
  // for the network. Not while the email field has focus: the passkey
  // suggestions may be open there, renewing would close them under the
  // user's finger. An expired challenge then fails once and the next
  // attempt gets a new one
  setInterval(() => {
    if (!busy && !fresh() && document.activeElement !== email) refresh()
  }, 30 * 1000)

  group.hidden = false
  btn.disabled = true // enabled by afterPrepare once the first challenge loads
  refresh()
}

passkeyLogin()
