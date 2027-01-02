# Changelog

## [Unreleased]

### Added
- 2027-01-02: tokens of an application that does not hold its key (fsharp-wasm-core#57): `Token.issue` and `Token.validate` over `Sign` and `Check` (`Host.secretSign` and `Host.secretVerify` of a server
  module), `Gate.authorizeThen` for a check that answers later, and `Gate.unkeyed`.  The tokens are those of `JwtTokenProvider`.

## [0.2.12-preview] - 2027-01-02

The same package on the platform's 0.2.12-preview, so that an application names one version for all of the platform.

### Changed
- 2027-01-02: built and tested with the platform's libraries and compiler 0.2.12-preview.

## [0.2.10-preview] - 2027-01-02

The same package on the platform's 0.2.10-preview, so that an application names one version for all of the platform.

### Changed
- 2027-01-02: built and tested with the platform's libraries and compiler 0.2.10-preview.

## [0.2.8-preview] - 2027-01-01

The first release of the package.

### Added
- 2027-01-01: platform libraries and compiler 0.2.8-preview; `Form` (urlencoded fields) moved to `FSharp.Wasm.Api`: `open FSharp.Wasm.Api` to decode a callback.
- 2026-12-29: **`IdToken.verify`** for ID tokens that did not come from the token endpoint: the signature against the provider's key set (`SigningKeys`: kept a day, refetched for an unknown key at most once a
  minute), then the claims. The cryptography is the platform's (the `Verify` port). Breaking: `Provider.openId` takes the key set's address, `OpenIdRules` has `Keys` and `Algorithms`.
- 2026-12-29: platform libraries and compiler 0.2.6-preview.
- 2026-12-28: `release.yml`: tests, packs, takes the package as an application does and publishes it; without a version a dry run.
- 2026-12-28: identities, capabilities, HS256 JSON Web Tokens, a token cache and `Gate`, merged from `FSharp.Wasm.Auth` of fsharp-wasm-backend and made portable. Over the original: one member a name in header and claims, and a `typ` of its own for the sealed pending sign-in.
- 2026-12-27: `FSharp.Wasm.Auth`: the authorization code flow (PKCE, state, nonce, RFC 9207 issuer, ID token validation, userinfo, refresh, logout, a sealed pending sign-in) and ten providers: Google, Microsoft Entra ID, Apple, GitHub, Facebook, LinkedIn, Auth0, Okta, Amazon Cognito, Keycloak.
