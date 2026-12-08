# Status

- Moved from Laravel 8 / Passport 10 / Mix 6 to **Laravel 13.44, Passport 13.12 and Vite** on 2026-11-27 (PR #27),
  which cleared 199 alerts.
- The API keeps `throttle:api` (60/min). The `scopes` / `scope` middleware aliases point at Passport 13's
  `CheckToken` / `CheckTokenForAnyScope`.
- The custom AuthorizationController was replaced by `App\Models\Passport\Client::skipsAuthorization()`: clients with
  `oauth_clients.trusted` skip the consent prompt.
- Pairs with miesaf/SSO-Client (client on :8001, server on :8000). 0 open alerts on 2026-11-28.
- Dependabot status across all of the owner's repos is kept in `miesaf/dimensikini-laravel`, `.claude/memories/github-repos.md`.
