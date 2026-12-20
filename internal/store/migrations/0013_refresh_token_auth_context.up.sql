-- how the user signed in for the grant a refresh token belongs to, carried
-- forward on every rotation, so a refreshed ID token repeats the original
-- acr, amr and auth_time (OIDC Core 12.2) instead of claiming a password
-- sign-in (a passkey sign-in has no password at all)
-- NULL for tokens issued before this migration: they keep the old values,
-- acr 0, amr pwd and the token's own created_at
ALTER TABLE oidc_refresh_tokens
    ADD COLUMN acr       text        NULL,
    ADD COLUMN amr       text[]      NULL,
    ADD COLUMN auth_time timestamptz NULL;
