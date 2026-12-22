package docs

// NavPage is one topic of the docs
// ID is used in the link (/docs#id), so changing it breaks saved links
type NavPage struct {
	ID    string
	Title string
	// Keywords are extra words that find this page in the search
	Keywords string
}

// NavGroup is a group of topics for one kind of reader
type NavGroup struct {
	ID    string
	Title string
	// Goal and Summary are shown on the start page
	Goal    string
	Summary string
	Pages   []NavPage
}

// navGroups returns the topics in the order they are shown
func navGroups() []NavGroup {
	return []NavGroup{
		{
			ID:      "using",
			Title:   "Use your account",
			Goal:    "I just want to sign in",
			Summary: "Sign in, change your password, add a passkey, or get back in when something goes wrong.",
			Pages: []NavPage{
				{ID: "sign-in", Title: "Sign in", Keywords: "login log in create account register password google github"},
				{ID: "your-account", Title: "Your account page", Keywords: "profile change password devices sign out logout log out sessions"},
				{ID: "two-factor", Title: "Two-factor and passkeys", Keywords: "2fa mfa totp authenticator app qr code fingerprint face security key backup codes"},
				{ID: "sign-in-help", Title: "Problems signing in", Keywords: "forgot reset password lost phone locked out disabled error help trouble"},
			},
		},
		{
			ID:      "server",
			Title:   "Run a server",
			Goal:    "I want to run LusoIAM",
			Summary: "Install it on a server, add people, choose how they sign in, and keep it healthy.",
			Pages: []NavPage{
				{ID: "introduction", Title: "What LusoIAM does", Keywords: "about overview features sso single sign-on"},
				{ID: "production", Title: "Install on a server", Keywords: "installation deploy docker compose setup requirements tls https cloudflare"},
				{ID: "people", Title: "Manage people", Keywords: "admin console users add invite lock disable delete reset password"},
				{ID: "mfa", Title: "Require two-factor", Keywords: "2fa mfa force enforce totp passkey"},
				{ID: "federation", Title: "Google, GitHub and others", Keywords: "federation upstream sso social login microsoft okta keycloak gitlab"},
				{ID: "operations", Title: "Keep it running", Keywords: "backup restore update upgrade logs health monitoring rotate key audit"},
			},
		},
		{
			ID:      "connect",
			Title:   "Connect an app",
			Goal:    "I want an app to use this sign-in",
			Summary: "Pick OpenID Connect, CAS or the reverse proxy, then follow the steps for it.",
			Pages: []NavPage{
				{ID: "choose", Title: "Choose a method", Keywords: "integrate integration which protocol sso"},
				{ID: "oidc", Title: "OpenID Connect", Keywords: "oauth oauth2 client id secret redirect uri pkce token"},
				{ID: "cas", Title: "CAS", Keywords: "service ticket validate"},
				{ID: "forward-auth", Title: "Behind a reverse proxy", Keywords: "caddy traefik forward auth headers proxy"},
			},
		},
		{
			ID:      "reference",
			Title:   "Look something up",
			Goal:    "I need one exact detail",
			Summary: "Every setting, every route, the security defaults, and what the words mean.",
			Pages: []NavPage{
				{ID: "environment", Title: "Settings", Keywords: "environment variables env configuration config"},
				{ID: "api", Title: "API routes", Keywords: "http rest endpoints admin api"},
				{ID: "security", Title: "Security defaults", Keywords: "headers cookies rate limit vulnerability"},
				{ID: "csrf", Title: "CSRF protection", Keywords: "token cross-site"},
				{ID: "glossary", Title: "Words explained", Keywords: "glossary terms meaning definition"},
			},
		},
		{
			ID:      "develop",
			Title:   "Work on the code",
			Goal:    "I want to change LusoIAM",
			Summary: "Run it on your machine, run the tests, and send a pull request.",
			Pages: []NavPage{
				{ID: "development", Title: "Run it on your machine", Keywords: "local development dev setup"},
				{ID: "scripts", Title: "Commands and tests", Keywords: "make makefile scripts lint"},
				{ID: "database", Title: "Database and migrations", Keywords: "postgres schema tables migrate"},
				{ID: "contribution", Title: "Contribute a change", Keywords: "contributing pull request branch commit"},
			},
		},
	}
}
