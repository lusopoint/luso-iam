DROP TABLE IF EXISTS webauthn_used_challenges;
ALTER TABLE user_mfa_methods DROP COLUMN IF EXISTS discoverable;
