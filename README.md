# fsharp-wasm-auth

**Authentication in F#, under .NET and as WebAssembly GC from the same sources.** Sign-in at somebody else's with OAuth 2.0 and OpenID Connect (authorization code flow only, with PKCE, state and nonce; ten providers ready, any other in one line), and for an application's own requests: identities, capabilities, HS256 tokens and a gate before its handlers. ID tokens handed in from elsewhere are verified against the provider's keys (RS256, ES256).

## Providers

| Provider | Value | Protocol | Notes |
|---|---|---|---|
| Google | `Providers.google`, `Providers.googleWorkspace "example.org"` | OpenID Connect | refresh token: `access_type=offline`, `prompt=consent` |
| Microsoft Entra ID | `Providers.microsoft (Directory "<tenant id>")`, `Common`, `Organizations`, `Consumers` | OpenID Connect | email verified only with the optional claim `xms_edov` |
| Apple | `Providers.apple`, secret: `Providers.appleSecret` | OpenID Connect | posted callback: cookie `SameSite=None; Secure`; name on the first sign-in only |
| GitHub | `Providers.github` | OAuth 2.0 | verified primary address through `user:email` |
| Facebook | `Providers.facebook`, `facebookAt "v27.0"` | OAuth 2.0 | `appsecret_proof`; an email is never marked verified |
| LinkedIn | `Providers.linkedin` | OpenID Connect | no PKCE, no nonce in its web flow |
| Auth0 | `Providers.auth0 "tenant.eu.auth0.com"` | OpenID Connect | API tokens: `Client.param "audience"` |
| Okta | `Providers.okta "tenant.okta.com" (Some "default")` | OpenID Connect | `None`: the org authorization server |
| Amazon Cognito | `Providers.cognito "<login domain>" "eu-central-1_AbCdEf"` | OpenID Connect | |
| Keycloak | `Providers.keycloak "https://id.example" "realm"` | OpenID Connect | |
| any other | `Provider.openId name issuers authorize token keys userInfo` | OpenID Connect | `keys`: its `jwks_uri` |

## Use

```bash
dotnet add package FSharp.Wasm.Auth --version 0.2.12-preview
```

The library opens no socket, reads no clock and draws no random numbers: the application brings them (`Ports`). Under .NET:

```fsharp
open System
open System.Security.Cryptography
open FSharp.Wasm.Api                                            // Form: the fields of a callback
open FSharp.Wasm.Auth

let ports =
    { Send = FSharp.Wasm.Store.Files.Http.call                      // package FSharp.Wasm.Store.Files
      Now = fun () -> DateTimeOffset.UtcNow.ToUnixTimeSeconds()
      Random = fun (n: int) -> RandomNumberGenerator.GetBytes n }

let app =
    Client.create Providers.google clientId (Secret clientSecret) "https://app.example/auth/callback"
    |> Client.param "prompt" "select_account"

// GET /login: keep the pending sign-in in this browser, then send it to the provider
let pending, location = SignIn.start ports app
let cookie = Pending.seal sealingKey pending      // Set-Cookie: …; HttpOnly; Secure; SameSite=Lax; Max-Age=600

// GET /auth/callback?code=…&state=… (Apple: a POST, the body decodes the same way)
match Pending.unseal sealingKey cookie with
| Ok pending ->
    SignIn.complete ports app pending (Form.decode query) (function
        | Ok signedIn -> welcome signedIn.Profile      // the account is (Profile.Issuer, Profile.Subject)
        | Error error -> refuse error)
| Error error -> refuse error
```

`SignIn.refresh` gets new tokens, `SignIn.logout` gives the provider's sign-out address. Apple's signer under .NET: `fun data -> Steps.ok (ecdsa.SignData(data, HashAlgorithmName.SHA256))`, with `ecdsa.ImportFromPem` of the `.p8` key.

## An ID token from somewhere else

A native application or another service hands one in: its signature is checked against the keys the provider publishes, then the rules above.

```fsharp
let keys = SigningKeys()                                  // one for as long as the application runs
let mobile = Client.create Providers.google mobileClientId Public "com.example.app:/callback"

IdToken.verify ports verify keys mobile (Some nonce) idToken (function
    | Ok profile -> welcome profile
    | Error error -> refuse error)
```

`verify` is the platform's cryptography (`Verify`), the library brings none of its own: in a server module `Host.verify` of `FSharp.Wasm.Server.Host` (0.2.8-preview), under .NET `RSA` / `ECDsa`
as [VerifierTests.fs](tests/FSharp.Wasm.Auth.Tests/VerifierTests.fs) does it. The provider's rules name the algorithms (`RS256` by default) and where the keys are; the token chooses neither. A key set is kept a
day, and an unknown key fetches it again at most once a minute.

## Tokens of your own, with the key elsewhere

`JwtTokenProvider` takes the key.  An application whose host keeps it sealed (fsharp-wasm-core `docs/sealing.md`) issues and checks the same tokens without ever having it:

```fsharp
let name = SecretName.forSigning "jwt"                       // the sealed key in the store: Host.seal name value

Token.issue (Host.secretSign name stored) (Some "me") None payload (function Ok token -> ... | Error why -> ...)

let gate = Gate.unkeyed |> Gate.require (HasRole "admin")    // bearer; the check below stands for a provider
Gate.authorizeThen (Token.validate (Host.secretVerify name stored) (Some "me") None now) gate req.Headers (function
    | Ok caller -> ...
    | Error refusal -> ...)                                  // 401 or 403, as `Gate.authorize`
```

## Your own requests

After the sign-in the application issues a token of its own and asks for it on every request. Headers are name and value, so the gate stands before the handlers of any host:

```fsharp
let tokens = JwtTokenProvider(key, Some "https://app.example", Some "api", ports.Now)   // key: 32 bytes or more
let cache = TokenCache ports.Now

let admins =
    { Gate.create (cache.Around tokens) with Extract = Gate.cookie "session" }         // `Gate.bearer` by default
    |> Gate.require (HasRole "admin")

let handler =
    Gate.protect admins (fun (r: Request) -> r.Headers) (fun refusal -> Http.text refusal.Status refusal.Reason) (fun caller request ->
        Http.text 200 caller.Identity.Subject)
```

`Request` and `Http` are those of `FSharp.Wasm.Server`; a handler that answers `Async` is protected the same way. A token is issued with `(tokens :> ITokenProvider).Generate`. 401 is a token that does not verify or none where one is required, 403 an identity the policy denies.

## What is checked, and what the application decides

- Checked: `state`, the age and the provider of the pending sign-in, `iss` of the callback (RFC 9207), and of the ID token `iss`, `aud`, `azp`, `exp`, `nbf`, `nonce`, `sub`; `sub` of userinfo.
- Of an own token: the HS256 signature first, then `alg`, `crit`, one member a name, `sub`, `exp`, `nbf`, and `iss` and `aud` where configured.
- **In a sign-in, the ID token's signature is not checked:** it comes from the token endpoint over TLS, where OpenID Connect Core 3.1.3.7 (6) lets TLS stand for it. A token from anywhere else goes through `IdToken.verify`, never through `Jwt.unverified`.
- **An account is `(Issuer, Subject)`.** Join two accounts by email only when `EmailVerified` is true and you trust that provider with it.

## Where it runs (2027-01-02)

- **.NET:** the 41 tests pass.
- **WebAssembly GC:** the 38 tests pass (the three with real keys are .NET only) with the compiler 0.2.12-preview, the tool of `.config/dotnet-tools.json` (0.2.3-preview does not compile it).
- **Packages:** `FwVersion` 0.2.12-preview.
- **Hosts:** as WebAssembly, the application also needs `Send` and `Random` from its host. A browser has both (public clients; the provider must allow the origin at its token endpoint). A server module has both with `FSharp.Wasm.Server.Host` 0.2.12-preview: `{ Send = Host.send; Now = …; Random = Host.random }`.
- Tested against ports of its own, not against live accounts of the ten providers.

## Build and test

```bash
eval "$(bash ../fsharp-wasm-core/tools/fw/latest.sh --export)"
```

```bash
bash build/test.sh dotnet
```

```bash
FSHARP_WASM_DIR=../fsharp-wasm bash build/test.sh wasm
```

## From the backend's `FSharp.Wasm.Auth` (merged 2026-12-28)

The identities, capabilities, tokens and middleware of fsharp-wasm-backend are here now, portable. The backend's project goes now that this package exists (fsharp-wasm-backend#14). What changed:

| there | here |
|---|---|
| `Auth.configure`, one global configuration (`AuthConfig`, `TokenConfig`) | a `Gate` value |
| `Auth.withAuth`, `Auth.verify`, over `HttpRequest` | `Gate.protect`, `Gate.authorize`, `Gate.verify`, over the headers |
| `Auth.extractBearerToken`, `Auth.extractCookieToken` | `Gate.bearer`, `Gate.cookie` |
| `AuthContext` (with the request) | `Principal`; the handler gets the request beside it |
| `TokenPayload` times as `DateTimeOffset` | seconds since 1970 (`int64`) |
| `Identity.isExpired identity` | `Identity.isExpired now identity` |
| `CacheTokens = true` | `TokenCache(now).Around provider` |

Left out: `SimpleTokenProvider` (unsigned tokens), `TokenStrategy.Paseto` (never implemented) and the `Requires…`, `Anonymous` and `NoTrace` attributes (nothing read them). `PatchFilter` and `SecureSubscription` stay in the backend: they filter GGBP patches, a layer above this one.

## Encrypted data

Signing in gives no key to decrypt with; how this library relates to the key layers: [docs/key-access.md](docs/key-access.md).

## License

[Apache License 2.0](LICENSE); see [NOTICE](NOTICE).
