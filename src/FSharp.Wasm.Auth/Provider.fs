namespace FSharp.Wasm.Auth

open FSharp.Wasm.Data

/// Who signed in.  An account is (Issuer, Subject); an email is not a key, and only a verified one may join two accounts.
type Profile =
    { Provider: string
      Issuer: string
      Subject: string
      Email: string option
      EmailVerified: bool
      Name: string option
      Picture: string option
      /// Everything the provider said, for what has no field here (`groups`, `tid`, `hd`, …).
      Claims: Json }

type Tokens =
    { Access: string
      Refresh: string option
      Id: string option
      /// Seconds.
      ExpiresIn: int option
      Scope: string option }

/// How the client shows who it is at the token endpoint.
[<NoEquality; NoComparison>]
type Credential =
    /// A browser or native application: no secret, PKCE always.
    | Public
    | Secret of string
    /// A secret made for every exchange, from the time (Apple).
    | Minted of (int64 -> Step<string>)

type TokenAuth =
    /// `client_secret_post`
    | Body
    /// `client_secret_basic`
    | Basic

[<NoEquality; NoComparison>]
type OpenIdRules =
    { /// Whether an `iss` is the provider's.
      Issuer: string -> bool
      /// What the provider adds to the rules of OpenID Connect.
      Check: Json -> Result<unit, string>
      EmailVerified: Json -> bool
      /// Whether the ID token echoes the nonce of the request.
      Nonce: bool
      /// Where the provider publishes the keys its ID tokens are signed with (`jwks_uri`), and the algorithms taken from it: what `IdToken.verify` goes by.
      Keys: string
      Algorithms: string list
      UserInfo: string option }

[<NoEquality; NoComparison>]
type Protocol =
    | OpenId of OpenIdRules
    /// Plain OAuth 2.0: who signed in is asked of an API with the access token (and the app's secret, where the API wants a proof of it).
    | OAuth of (Ports -> string option -> Tokens -> Step<Profile>)

[<NoEquality; NoComparison>]
type Provider =
    { Name: string
      Authorize: string
      Token: string
      Scopes: string list
      /// Parameters of the authorization request beyond the standard ones.
      Params: (string * string) list
      Pkce: bool
      TokenAuth: TokenAuth
      /// The address that ends the session at the provider: client id, where to come back to, the ID token.
      Logout: (string -> string -> string option -> string) option
      /// What the callback says beside the code (Apple's `user`), added to the profile.
      Complete: (string * string) list -> Profile -> Profile
      Protocol: Protocol }

[<RequireQualifiedAccess>]
module Provider =
    /// Any OpenID Connect provider: `issuers` and the endpoints of its discovery document.
    let openId (name: string) (issuers: string list) (authorize: string) (token: string) (keys: string) (userInfo: string option) : Provider =
        { Name = name
          Authorize = authorize
          Token = token
          Scopes = [ "openid"; "profile"; "email" ]
          Params = []
          Pkce = true
          TokenAuth = Body
          Logout = None
          Complete = fun _ profile -> profile
          Protocol =
            OpenId
                { Issuer = fun issuer -> List.contains issuer issuers
                  Check = fun _ -> Ok()
                  EmailVerified = Claims.flag "email_verified"
                  Nonce = true
                  Keys = keys
                  Algorithms = [ "RS256" ]
                  UserInfo = userInfo } }

    /// The provider with other OpenID Connect rules; a plain OAuth provider stays as it is.
    let rules (change: OpenIdRules -> OpenIdRules) (provider: Provider) : Provider =
        match provider.Protocol with
        | OpenId current -> { provider with Protocol = OpenId(change current) }
        | OAuth _ -> provider

    /// The profile that claims with the standard names describe.
    let profile (provider: string) (emailVerified: bool) (claims: Json) : Profile =
        let email = Claims.text "email" claims
        let parts = [ Claims.text "given_name" claims; Claims.text "family_name" claims ] |> List.choose id
        let name =
            Claims.text "name" claims
            |> Option.orElse (if parts.IsEmpty then None else Some(String.concat " " parts))
            |> Option.orElse (Claims.text "preferred_username" claims)
        { Provider = provider
          Issuer = defaultArg (Claims.text "iss" claims) ""
          Subject = defaultArg (Claims.text "sub" claims) ""
          Email = email
          EmailVerified = email.IsSome && emailVerified
          Name = name
          Picture = Claims.text "picture" claims
          Claims = claims }
