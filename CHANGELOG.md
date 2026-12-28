# Changelog

## [Unreleased]

### Added
- 2026-12-28: `release.yml`: tests, packs, takes the package as an application does and publishes it; without a version a dry run.
- 2026-12-28: identities, capabilities, HS256 JSON Web Tokens, a token cache and `Gate`, merged from `FSharp.Wasm.Auth` of fsharp-wasm-backend and made portable. Over the original: one member a name in header and claims, and a `typ` of its own for the sealed pending sign-in.
- 2026-12-27: `FSharp.Wasm.Auth`: the authorization code flow (PKCE, state, nonce, RFC 9207 issuer, ID token validation, userinfo, refresh, logout, a sealed pending sign-in) and ten providers: Google, Microsoft Entra ID, Apple, GitHub, Facebook, LinkedIn, Auth0, Okta, Amazon Cognito, Keycloak.
