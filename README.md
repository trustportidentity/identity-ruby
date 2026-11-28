# TrustPort Identity Ruby SDK

Official Ruby SDK for integrating **TrustPort Identity** into Ruby on Rails, Sinatra, and Ruby services using OAuth 2.0, OpenID Connect (OIDC), and PKCE with zero external gem dependencies.

## Requirements

- Ruby `2.6` or later
- A TrustPort Identity application (`client_id`, `redirect_uri`, and `client_secret` for confidential server-side apps)

## Installation

Add to your `Gemfile`:

```ruby
gem "trustportidentity-identity", git: "https://github.com/trustportidentity/identity-ruby.git", tag: "v1.0.0"
```

## Quick Start

```ruby
require "trustportidentity/identity"

client = TrustPortIdentity::Identity::Client.new(
  issuer: ENV.fetch("TRUSTPORT_ISSUER"), # e.g. "https://id.trustportidentity.com"
  client_id: ENV.fetch("TRUSTPORT_CLIENT_ID"),
  client_secret: ENV.fetch("TRUSTPORT_CLIENT_SECRET", ""),
  redirect_uri: "https://app.example.com/auth/callback"
)

pkce = TrustPortIdentity::Identity.generate_pkce
state = TrustPortIdentity::Identity.generate_state
nonce = TrustPortIdentity::Identity.generate_nonce

# Store state, nonce, and pkce[:code_verifier] in session
auth_url = client.build_authorization_url(
  state: state,
  nonce: nonce,
  code_challenge: pkce[:code_challenge]
)
```

### Verify Callback & Fetch User Info

```ruby
code = client.verify_callback(params.to_unsafe_h, expected_state: session.delete(:oauth_state))
tokens = client.exchange_code(code: code, code_verifier: session.delete(:code_verifier))
profile = client.get_userinfo(tokens["access_token"])
```

## Security Best Practices

- Keep `TRUSTPORT_CLIENT_SECRET` in environment variables or encrypted Rails credentials.
- Always validate `state` and `iss` via `verify_callback` before exchanging an authorization code.
