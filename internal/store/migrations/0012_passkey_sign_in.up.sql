-- passkey sign-in without a password

-- whether a passkey is stored on the authenticator together with the account
-- (a discoverable credential), which is what lets it sign in without a password
-- NULL means unknown: keys added before this migration
ALTER TABLE user_mfa_methods ADD COLUMN discoverable boolean NULL;

-- passkey sign-in challenges that were already used, so a captured passkey
-- response cannot be replayed while its signed challenge cookie is still valid
-- rows are swept by the cleanup service once they expire
CREATE TABLE webauthn_used_challenges (
    challenge_hash bytea       PRIMARY KEY,
    expires_at     timestamptz NOT NULL
);

CREATE INDEX webauthn_used_challenges_expires_idx ON webauthn_used_challenges (expires_at);
