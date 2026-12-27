namespace FSharp.Wasm.Auth

open System.Text
open FSharp.Wasm.Api
open FSharp.Wasm.Data

/// An application as a provider knows it.
[<NoEquality; NoComparison>]
type Client =
    { Provider: Provider
      Id: string
      Credential: Credential
      RedirectUri: string
      Scopes: string list
      Params: (string * string) list }

[<RequireQualifiedAccess>]
module Client =
    let create (provider: Provider) (id: string) (credential: Credential) (redirectUri: string) : Client =
        { Provider = provider
          Id = id
          Credential = credential
          RedirectUri = redirectUri
          Scopes = provider.Scopes
          Params = provider.Params }

    /// More than the provider's default: `offline_access` for a refresh token, an API's own scopes.
    let scope (scopes: string list) (client: Client) : Client =
        { client with Scopes = client.Scopes @ (scopes |> List.filter (fun s -> not (List.contains s client.Scopes))) }

    /// A parameter of the authorization request: `prompt`, `login_hint`, Google's `access_type=offline`, Auth0's `audience`.
    let param (name: string) (value: string) (client: Client) : Client =
        { client with Params = (client.Params |> List.filter (fun (n, _) -> n <> name)) @ [ name, value ] }

/// What of a sign-in waits for its callback.  It belongs to one browser: keep it on the server, or give it to that browser sealed.
type Pending =
    { Provider: string
      State: string
      Nonce: string
      Verifier: string
      /// Seconds since 1970-01-01 UTC.
      Expires: int64 }

[<RequireQualifiedAccess>]
module Pending =
    let private mac (key: byte[]) (payload: string) =
        if key.Length < 32 then failwith "a sealing key has at least 32 bytes"
        Sha256.hmac key (Encoding.UTF8.GetBytes payload)

    /// The pending sign-in as a text its owner can hold (a `HttpOnly; Secure` cookie) and cannot change.  It is signed, not encrypted.
    let seal (key: byte[]) (pending: Pending) : string =
        let json =
            JObj
                [ "p", JStr pending.Provider
                  "s", JStr pending.State
                  "n", JStr pending.Nonce
                  "v", JStr pending.Verifier
                  "e", JNum(float pending.Expires) ]
        let payload = Base64.encodeUrl (Encoding.UTF8.GetBytes(Json.stringify json))
        payload + "." + Base64.encodeUrl (mac key payload)

    let unseal (key: byte[]) (sealed': string) : Result<Pending, AuthError> =
        let signed =
            match sealed'.Split('.') with
            | [| payload; signature |] when Base64.decodeUrl signature |> Option.exists (Sha256.equal (mac key payload)) ->
                Base64.decodeUrl payload |> Option.bind (fun b -> Json.tryParse (Encoding.UTF8.GetString b))
            | _ -> None
        match signed with
        | Some json ->
            let text name = defaultArg (Claims.text name json) ""
            Ok
                { Provider = text "p"
                  State = text "s"
                  Nonce = text "n"
                  Verifier = text "v"
                  Expires = defaultArg (Claims.number "e" json) 0L }
        | None -> Error(Forged "the pending sign-in was not sealed with this key")

type Session = { Identity: Identity; Tokens: Tokens }

/// The authorization code flow (RFC 6749, RFC 7636, RFC 9207, OpenID Connect Core 1.0).
[<RequireQualifiedAccess>]
module Auth =
    /// How long a person has to sign in.
    let private lifetime = 600L
    /// How far the clocks of two machines may be apart.
    let private leeway = 60L

    let private usesPkce (client: Client) =
        client.Provider.Pkce || (match client.Credential with Public -> true | _ -> false)

    /// The S256 code challenge of a verifier.
    let challenge (verifier: string) : string = Base64.encodeUrl (Sha256.hash (Encoding.UTF8.GetBytes verifier))

    /// The beginning of a sign-in: what to keep, and where to send the browser.
    let start (ports: Ports) (client: Client) : Pending * string =
        let random (bytes: int) = Base64.encodeUrl (ports.Random bytes)
        let pending =
            { Provider = client.Provider.Name
              State = random 16
              Nonce = random 16
              Verifier = random 32
              Expires = ports.Now() + lifetime }
        let nonce =
            match client.Provider.Protocol with
            | OpenId rules when rules.Nonce -> [ "nonce", pending.Nonce ]
            | _ -> []
        let pkce =
            if usesPkce client then [ "code_challenge", challenge pending.Verifier; "code_challenge_method", "S256" ] else []
        let query =
            [ "response_type", "code"
              "client_id", client.Id
              "redirect_uri", client.RedirectUri
              "scope", String.concat " " client.Scopes
              "state", pending.State ]
            @ nonce @ pkce @ client.Params
        pending, Form.query client.Provider.Authorize query

    let private tokens (answer: Json) : Result<Tokens, AuthError> =
        match Claims.text "access_token" answer with
        | None -> Error(Invalid "the token answer has no access_token")
        | Some access ->
            Ok
                { Access = access
                  Refresh = Claims.text "refresh_token" answer
                  Id = Claims.text "id_token" answer
                  ExpiresIn =
                    match Json.field "expires_in" answer with
                    | Some(JNum n) -> Some(int n)
                    | Some(JStr s) -> Numbers.parseInt s
                    | _ -> None
                  Scope = Claims.text "scope" answer }

    let private exchange (ports: Ports) (client: Client) (grant: (string * string) list) : Step<Tokens> =
        let send (headers: (string * string) list) (fields: (string * string) list) : Step<Tokens> =
            step {
                let! answer =
                    Http.json ports "POST" client.Provider.Token (("content-type", "application/x-www-form-urlencoded") :: headers) (Form.encode (grant @ fields))
                return! Steps.ofResult (tokens answer)
            }
        let inBody (secret: string) = send [] [ "client_id", client.Id; "client_secret", secret ]
        match client.Credential with
        | Public -> send [] [ "client_id", client.Id ]
        | Secret secret ->
            match client.Provider.TokenAuth with
            | Body -> inBody secret
            | Basic ->
                let pair = Url.encode client.Id + ":" + Url.encode secret
                send [ "authorization", "Basic " + Base64.encode (Encoding.UTF8.GetBytes pair) ] []
        | Minted mint ->
            step {
                let! secret = mint (ports.Now())
                return! inBody secret
            }

    /// The rules of OpenID Connect Core 3.1.3.7 for an ID token from the token endpoint.
    let private validate (now: int64) (clientId: string) (rules: OpenIdRules) (nonce: string option) (claims: Json) : Result<unit, AuthError> =
        let audiences =
            match Json.field "aud" claims with
            | Some(JStr a) -> [ a ]
            | Some(JArr items) -> items |> List.choose (fun item -> match item with JStr a -> Some a | _ -> None)
            | _ -> []
        let party = Claims.text "azp" claims
        let fault =
            if not (Claims.text "iss" claims |> Option.exists rules.Issuer) then "the issuer is not the provider's"
            elif not (List.contains clientId audiences) then "it is for another client"
            elif (audiences.Length > 1 && party.IsNone) || (party.IsSome && party <> Some clientId) then "another party is authorized"
            elif not (Claims.number "exp" claims |> Option.exists (fun t -> t > now - leeway)) then "it has expired"
            elif Claims.number "nbf" claims |> Option.exists (fun t -> t > now + leeway) then "it is not valid yet"
            elif nonce |> Option.exists (fun n -> Claims.text "nonce" claims <> Some n) then "the nonce is not the request's"
            elif (Claims.text "sub" claims).IsNone then "it has no subject"
            else ""
        let checked' = if fault = "" then rules.Check claims else Error fault
        checked' |> Result.mapError (fun reason -> Invalid("ID token: " + reason))

    /// The claims of the ID token, with what the userinfo endpoint adds; its answer must be about the same subject (OpenID Connect Core 5.3.2).
    let private enrich (ports: Ports) (url: string) (accessToken: string) (claims: Json) : Step<Json> =
        step {
            let! info = Http.get ports url accessToken []
            let same = Claims.text "sub" info = Claims.text "sub" claims
            let! merged =
                match claims, info with
                | JObj signed, JObj more when same ->
                    Steps.ok (JObj(signed @ (more |> List.filter (fun (name, _) -> (Json.field name claims).IsNone))))
                | _ -> Steps.ofResult (Error(Invalid "userinfo is about somebody else"))
            return merged
        }

    let private openId (ports: Ports) (client: Client) (rules: OpenIdRules) (nonce: string) (given: Tokens) : Step<Identity> =
        step {
            let! idToken =
                Steps.ofResult (
                    match given.Id with
                    | Some token -> Ok token
                    | None -> Error(Invalid "no id_token: is the scope `openid` asked for?")
                )
            let! claims = Steps.ofResult (Jwt.unverified idToken)
            let expected = if rules.Nonce then Some nonce else None
            do! Steps.ofResult (validate (ports.Now()) client.Id rules expected claims)
            let thin = (Claims.text "email" claims).IsNone || (Claims.text "name" claims).IsNone
            let! all =
                match rules.UserInfo with
                | Some url when thin -> enrich ports url given.Access claims
                | _ -> Steps.ok claims
            return Provider.identity client.Provider.Name (rules.EmailVerified all) all
        }

    /// The code of a callback that answers this pending sign-in.
    let private code (now: int64) (client: Client) (pending: Pending) (callback: (string * string) list) : Result<string, AuthError> =
        let param name = callback |> List.tryFind (fun (n, _) -> n = name) |> Option.map snd
        let foreignIssuer =
            match client.Provider.Protocol, param "iss" with
            | OpenId rules, Some issuer -> not (rules.Issuer issuer)
            | _ -> false
        if pending.Provider <> client.Provider.Name then Error(Forged "the sign-in was started with another provider")
        elif now > pending.Expires then Error(Forged "the sign-in took too long")
        elif pending.State = "" || param "state" <> Some pending.State then Error(Forged "the state is not the request's")
        elif foreignIssuer then Error(Forged "the answer comes from another issuer")
        else
            match param "error", param "code" with
            | Some error, _ -> Error(Refused(error, defaultArg (param "error_description") ""))
            | None, Some value -> Ok value
            | None, None -> Error(Invalid "the callback has no code")

    /// The end of a sign-in.  `callback`: the fields of the query, or of the posted form (`Form.decode`).
    let complete (ports: Ports) (client: Client) (pending: Pending) (callback: (string * string) list) : Step<Session> =
        step {
            let! value = Steps.ofResult (code (ports.Now()) client pending callback)
            let verifier = if usesPkce client then [ "code_verifier", pending.Verifier ] else []
            let! given =
                exchange ports client ([ "grant_type", "authorization_code"; "code", value; "redirect_uri", client.RedirectUri ] @ verifier)
            let! identity =
                match client.Provider.Protocol with
                | OpenId rules -> openId ports client rules pending.Nonce given
                | OAuth profile ->
                    let secret = match client.Credential with Secret s -> Some s | _ -> None
                    profile ports secret given
            return { Identity = client.Provider.Complete callback identity; Tokens = given }
        }

    /// New tokens for a refresh token; the old one stays where the provider does not rotate it.
    let refresh (ports: Ports) (client: Client) (refreshToken: string) : Step<Tokens> =
        step {
            let! given = exchange ports client [ "grant_type", "refresh_token"; "refresh_token", refreshToken ]
            return { given with Refresh = given.Refresh |> Option.orElse (Some refreshToken) }
        }

    /// Where to send the browser to sign out at the provider too; None where the provider has no such address.
    let logout (client: Client) (returnTo: string) (idToken: string option) : string option =
        client.Provider.Logout |> Option.map (fun address -> address client.Id returnTo idToken)
