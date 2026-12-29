namespace FSharp.Wasm.Auth

open System.Text
open FSharp.Wasm.Api
open FSharp.Wasm.Data

/// Which accounts of Microsoft Entra ID may sign in.
type Tenant =
    /// Work, school and personal accounts.
    | Common
    | Organizations
    | Consumers
    /// One directory, by its tenant id (a GUID, not a domain name).
    | Directory of tenantId: string

/// The ten.  Endpoints and issuers as the providers' discovery documents name them (read 2026-12-27).  Key sets (2026-12-29): Google, Microsoft, Apple,
/// LinkedIn and Auth0 from their discovery documents; Okta, Cognito and Keycloak from their documentation.
[<RequireQualifiedAccess>]
module Providers =
    let private origin (domain: string) =
        let trimmed = domain.TrimEnd('/')
        if trimmed.StartsWith "https://" || trimmed.StartsWith "http://" then trimmed else "https://" + trimmed

    let private endSession (url: string) (returnName: string) (hinted: bool) =
        Some(fun (clientId: string) (returnTo: string) (idToken: string option) ->
            let hint =
                match idToken with
                | Some token when hinted -> [ "id_token_hint", token ]
                | _ -> []
            Form.query url ([ "client_id", clientId; returnName, returnTo ] @ hint))

    // ── 1. Google ──

    /// A refresh token: `Client.param "access_type" "offline" >> Client.param "prompt" "consent"`.
    let google : Provider =
        Provider.openId "google" [ "https://accounts.google.com"; "accounts.google.com" ]
            "https://accounts.google.com/o/oauth2/v2/auth" "https://oauth2.googleapis.com/token" "https://www.googleapis.com/oauth2/v3/certs"
            (Some "https://openidconnect.googleapis.com/v1/userinfo")

    /// Google for one Workspace domain: `hd` on the request is a hint to the account chooser, the claim is the proof.
    let googleWorkspace (domain: string) : Provider =
        { google with Params = [ "hd", domain ] }
        |> Provider.rules (fun rules ->
            { rules with Check = fun claims -> if Claims.text "hd" claims = Some domain then Ok() else Error("the account is not of " + domain) })

    // ── 2. Microsoft Entra ID ──

    let private consumerDirectory = "9188040d-6c67-4c5b-b112-36a304b66dad"

    /// An email of Entra ID is verified only with the optional claim `xms_edov`: a directory's administrator can write any address into an account.
    let microsoft (tenant: Tenant) : Provider =
        let host = "https://login.microsoftonline.com/"
        let segment =
            match tenant with
            | Common -> "common"
            | Organizations -> "organizations"
            | Consumers -> "consumers"
            | Directory id -> id.ToLowerInvariant()
        let admits (tid: string) =
            match tenant with
            | Common -> true
            | Organizations -> tid <> consumerDirectory
            | Consumers -> tid = consumerDirectory
            | Directory _ -> tid = segment
        let provider =
            Provider.openId "microsoft" [] (host + segment + "/oauth2/v2.0/authorize") (host + segment + "/oauth2/v2.0/token") (host + segment + "/discovery/v2.0/keys") None
        { provider with
            Logout = endSession (host + segment + "/oauth2/v2.0/logout") "post_logout_redirect_uri" true }
        |> Provider.rules (fun rules ->
            { rules with
                Issuer = fun issuer -> issuer.StartsWith host && issuer.EndsWith "/v2.0"
                Check =
                    fun claims ->
                        match Claims.text "tid" claims with
                        | Some tid when Claims.text "iss" claims = Some(host + tid + "/v2.0") && admits tid -> Ok()
                        | _ -> Error "this directory may not sign in"
                EmailVerified = Claims.flag "xms_edov" })

    // ── 3. Apple ──

    /// Apple posts the name beside the code, on the first sign-in only.  It is not signed, so nothing else is taken from it.
    let private appleName (callback: (string * string) list) (profile: Profile) : Profile =
        let posted =
            callback
            |> List.tryFind (fun (name, _) -> name = "user")
            |> Option.bind (fun (_, value) -> Json.tryParse value)
            |> Option.bind (Json.field "name")
        match posted with
        | Some name ->
            match [ Claims.text "firstName" name; Claims.text "lastName" name ] |> List.choose id with
            | [] -> profile
            | parts -> { profile with Name = Some(String.concat " " parts) }
        | None -> profile

    /// The callback is a cross-site POST (`response_mode=form_post`): the cookie of the pending sign-in needs `SameSite=None; Secure`.
    let apple : Provider =
        { Provider.openId "apple" [ "https://appleid.apple.com" ] "https://appleid.apple.com/auth/authorize" "https://appleid.apple.com/auth/token" "https://appleid.apple.com/auth/keys" None with
            Scopes = [ "openid"; "name"; "email" ]
            Params = [ "response_mode", "form_post" ]
            Pkce = false
            Complete = appleName }

    /// Apple's client secret: a JWT signed with the key of the developer account (ES256), made anew for every exchange and good for five minutes.
    /// `sign`: ECDSA P-256 with SHA-256, the signature as r and s (64 bytes), which both `ECDsa.SignData` and WebCrypto give.
    let appleSecret (teamId: string) (keyId: string) (serviceId: string) (sign: byte[] -> Step<byte[]>) : Credential =
        Minted(fun now ->
            let header = JObj [ "alg", JStr "ES256"; "kid", JStr keyId ]
            let claims =
                JObj
                    [ "iss", JStr teamId
                      "iat", JNum(float now)
                      "exp", JNum(float (now + 300L))
                      "aud", JStr "https://appleid.apple.com"
                      "sub", JStr serviceId ]
            let input = Jwt.signingInput header claims
            step {
                let! signature = sign (Encoding.UTF8.GetBytes input)
                return input + "." + Base64.encodeUrl signature
            })

    // ── 4. GitHub ──

    let private githubProfile (ports: Ports) (_: string option) (tokens: Tokens) : Step<Profile> =
        let ask (path: string) =
            Http.get ports ("https://api.github.com" + path) tokens.Access
                [ "accept", "application/vnd.github+json"; "user-agent", "fsharp-wasm-auth"; "x-github-api-version", "2022-11-28" ]
        step {
            let! user = ask "/user"
            // the address of the profile is whatever was typed there; the verified one is in the list, which needs the scope user:email
            let! listed = Steps.optional (ask "/user/emails")
            let verified =
                match listed with
                | Some(JArr entries) ->
                    let checked' = entries |> List.filter (Claims.flag "verified")
                    checked'
                    |> List.tryFind (Claims.flag "primary")
                    |> Option.orElse (List.tryHead checked')
                    |> Option.bind (Claims.text "email")
                | _ -> None
            let! subject =
                Steps.ofResult (
                    match Claims.number "id" user with
                    | Some id -> Ok(string id)
                    | None -> Error(Invalid "GitHub named no user id")
                )
            return
                { Provider = "github"
                  Issuer = "https://github.com"
                  Subject = subject
                  Email = verified |> Option.orElse (Claims.text "email" user)
                  EmailVerified = verified.IsSome
                  Name = Claims.text "name" user |> Option.orElse (Claims.text "login" user)
                  Picture = Claims.text "avatar_url" user
                  Claims = user }
        }

    let github : Provider =
        { Name = "github"
          Authorize = "https://github.com/login/oauth/authorize"
          Token = "https://github.com/login/oauth/access_token"
          Scopes = [ "read:user"; "user:email" ]
          Params = []
          Pkce = true
          TokenAuth = Body
          Logout = None
          Complete = fun _ profile -> profile
          Protocol = OAuth githubProfile }

    // ── 5. Facebook ──

    let private facebookProfile (version: string) (ports: Ports) (secret: string option) (tokens: Tokens) : Step<Profile> =
        // the proof that the call comes from the holder of the app secret (required where the app says so)
        let proof =
            match secret with
            | Some key -> [ "appsecret_proof", Sha256.toHex (Sha256.hmac (Encoding.UTF8.GetBytes key) (Encoding.UTF8.GetBytes tokens.Access)) ]
            | None -> []
        let url = Form.query ("https://graph.facebook.com/" + version + "/me") ([ "fields", "id,name,email,picture.type(large)" ] @ proof)
        step {
            let! user = Http.get ports url tokens.Access []
            let! subject =
                Steps.ofResult (
                    match Claims.text "id" user with
                    | Some id -> Ok id
                    | None -> Error(Invalid "Facebook named no user id")
                )
            return
                { Provider = "facebook"
                  Issuer = "https://www.facebook.com"
                  Subject = subject
                  Email = Claims.text "email" user
                  EmailVerified = false
                  Name = Claims.text "name" user
                  Picture = Json.field "picture" user |> Option.bind (Json.field "data") |> Option.bind (Claims.text "url")
                  Claims = user }
        }

    /// Facebook Login at a version of the Graph API (`v27.0`).
    let facebookAt (version: string) : Provider =
        { Name = "facebook"
          Authorize = "https://www.facebook.com/" + version + "/dialog/oauth"
          Token = "https://graph.facebook.com/" + version + "/oauth/access_token"
          Scopes = [ "public_profile"; "email" ]
          Params = []
          Pkce = false
          TokenAuth = Body
          Logout = None
          Complete = fun _ profile -> profile
          Protocol = OAuth(facebookProfile version) }

    let facebook : Provider = facebookAt "v27.0"

    // ── 6. LinkedIn ──

    /// Its web flow knows neither PKCE nor the nonce: the state and the client secret are what protect it.
    let linkedin : Provider =
        { Provider.openId "linkedin" [ "https://www.linkedin.com/oauth"; "https://www.linkedin.com" ]
              "https://www.linkedin.com/oauth/v2/authorization" "https://www.linkedin.com/oauth/v2/accessToken" "https://www.linkedin.com/oauth/openid/jwks"
              (Some "https://api.linkedin.com/v2/userinfo") with
            Pkce = false }
        |> Provider.rules (fun rules -> { rules with Nonce = false })

    // ── 7. Auth0 ──

    /// `domain`: `tenant.eu.auth0.com` or a custom domain.  For an API's access token: `Client.param "audience" …`.
    let auth0 (domain: string) : Provider =
        let url = origin domain
        { Provider.openId "auth0" [ url + "/" ] (url + "/authorize") (url + "/oauth/token") (url + "/.well-known/jwks.json") (Some(url + "/userinfo")) with
            Logout = endSession (url + "/v2/logout") "returnTo" false }

    // ── 8. Okta ──

    /// `server`: None for the org authorization server, Some "default" or an id for a custom one.
    let okta (domain: string) (server: string option) : Provider =
        let url = origin domain
        let issuer, api =
            match server with
            | Some id -> url + "/oauth2/" + id, url + "/oauth2/" + id + "/v1"
            | None -> url, url + "/oauth2/v1"
        { Provider.openId "okta" [ issuer ] (api + "/authorize") (api + "/token") (api + "/keys") (Some(api + "/userinfo")) with
            TokenAuth = Basic
            Logout = endSession (api + "/logout") "post_logout_redirect_uri" true }

    // ── 9. Amazon Cognito ──

    /// `domain`: the domain of the pool's managed login; `userPoolId`: `eu-central-1_AbCdEf`, whose prefix is the region.
    let cognito (domain: string) (userPoolId: string) : Provider =
        let url = origin domain
        let region = userPoolId.Substring(0, max 0 (userPoolId.IndexOf '_'))
        let issuer = "https://cognito-idp." + region + ".amazonaws.com/" + userPoolId
        { Provider.openId "cognito" [ issuer ] (url + "/oauth2/authorize") (url + "/oauth2/token") (issuer + "/.well-known/jwks.json") (Some(url + "/oauth2/userInfo")) with
            TokenAuth = Basic
            Logout = endSession (url + "/logout") "logout_uri" false }

    // ── 10. Keycloak ──

    let keycloak (baseUrl: string) (realm: string) : Provider =
        let issuer = origin baseUrl + "/realms/" + Url.encode realm
        let api = issuer + "/protocol/openid-connect"
        { Provider.openId "keycloak" [ issuer ] (api + "/auth") (api + "/token") (api + "/certs") (Some(api + "/userinfo")) with
            Logout = endSession (api + "/logout") "post_logout_redirect_uri" true }
