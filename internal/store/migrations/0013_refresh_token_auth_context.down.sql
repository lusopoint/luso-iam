ALTER TABLE oidc_refresh_tokens
    DROP COLUMN IF EXISTS acr,
    DROP COLUMN IF EXISTS amr,
    DROP COLUMN IF EXISTS auth_time;
