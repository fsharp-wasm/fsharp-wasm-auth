/// The connectors against ports of their own: what is sent, what is taken and what is refused.  Under .NET and as WebAssembly GC.
module FSharp.Wasm.Auth.Tests.SignInTests

open System.Text
open Wasmecto
open FSharp.Wasm.Data
open FSharp.Wasm.Api
open FSharp.Wasm.Auth

let private now = 1_800_000_000L
let private redirect = "https://app.example/callback"
let private key = Array.create 32 7uy

/// A request as the fake network saw it.
type private Sent =
    { Verb: string
      Url: string
      Headers: (string * string) list
      Body: string }

/// Ports that answer from `reply` and remember what was asked.
let private fake (reply: string -> Result<int * string, string>) =
    let sent = ResizeArray<Sent>()
    let mutable draws = 0
    let ports =
        { Send =
            fun verb url headers body k ->
                sent.Add { Verb = verb; Url = url; Headers = headers; Body = body }
                k (reply url)
          Now = fun () -> now
          Random =
            fun n ->
                draws <- draws + 1
                Array.create n (byte draws) }
    ports, sent

let private silent : Ports = fst (fake (fun _ -> Error "not expected"))

let private run (s: Step<'T>) : Result<'T, AuthError> =
    let mutable answer = None
    s (fun r -> answer <- Some r)
    match answer with
    | Some r -> r
    | None -> failwith "the step did not answer"

let private describe (e: AuthError) : string =
    match e with
    | Refused(code, description) -> "refused: " + code + " " + description
    | Forged reason -> "forged: " + reason
    | Invalid reason -> "invalid: " + reason
    | Http(status, body) -> "status " + string status + ": " + body
    | Unreachable reason -> "unreachable: " + reason

let private value (r: Result<'T, AuthError>) : 'T =
    match r with
    | Ok v -> v
    | Error e -> failwith (describe e)

let private client (provider: Provider) = Client.create provider "app" (Secret "s3cret") redirect

let private token (claims: (string * Json) list) =
    Jwt.signingInput (JObj [ "alg", JStr "RS256" ]) (JObj claims) + ".c2ln"

/// Claims that pass, for this issuer and this nonce; `changes` replaces or adds.
let private claims (issuer: string) (nonce: string) (changes: (string * Json) list) =
    let standard =
        [ "iss", JStr issuer
          "aud", JStr "app"
          "sub", JStr "u-1"
          "exp", JNum(float (now + 300L))
          "nonce", JStr nonce
          "email", JStr "ada@example.org"
          "email_verified", JBool true
          "name", JStr "Ada Lovelace" ]
    (standard |> List.filter (fun (name, _) -> not (changes |> List.exists (fun (n, _) -> n = name)))) @ changes

let private ok (json: (string * Json) list) : Result<int * string, string> = Ok(200, Json.stringify (JObj json))

let private tokenAnswer (idToken: string) =
    ok [ "access_token", JStr "at"; "refresh_token", JStr "rt"; "expires_in", JNum 3600.0; "id_token", JStr idToken ]

/// A whole sign-in: the pending one, the callback that answers it, the provider's answers.
let private signIn (app: Client) (extra: (string * string) list) (reply: Pending -> string -> Result<int * string, string>) =
    let pending, _ = SignIn.start silent app
    let ports, sent = fake (reply pending)
    run (SignIn.complete ports app pending ([ "state", pending.State; "code", "c0de" ] @ extra)), sent

let private signInWith (app: Client) (issuer: string) (changes: (string * Json) list) =
    signIn app [] (fun pending _ -> tokenAnswer (token (claims issuer pending.Nonce changes)))

let private field (name: string) (url: string) =
    let query = url.Substring(url.IndexOf '?' + 1)
    Form.decode query |> List.tryFind (fun (n, _) -> n = name) |> Option.map snd

let private header (name: string) (sent: Sent) = sent.Headers |> List.tryFind (fun (n, _) -> n = name) |> Option.map snd

let private tenant = "11111111-2222-3333-4444-555555555555"

/// The OpenID Connect providers with the address their sign-in starts at and an issuer they use.
let private openIdProviders : (Provider * string * string) list =
    [ Providers.google, "https://accounts.google.com/o/oauth2/v2/auth?", "accounts.google.com"
      Providers.microsoft (Directory tenant), "https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/authorize?", "https://login.microsoftonline.com/" + tenant + "/v2.0"
      Providers.apple, "https://appleid.apple.com/auth/authorize?", "https://appleid.apple.com"
      Providers.linkedin, "https://www.linkedin.com/oauth/v2/authorization?", "https://www.linkedin.com/oauth"
      Providers.auth0 "t.eu.auth0.com", "https://t.eu.auth0.com/authorize?", "https://t.eu.auth0.com/"
      Providers.okta "t.okta.com" (Some "default"), "https://t.okta.com/oauth2/default/v1/authorize?", "https://t.okta.com/oauth2/default"
      Providers.cognito "t.auth.eu-central-1.amazoncognito.com" "eu-central-1_Ab1", "https://t.auth.eu-central-1.amazoncognito.com/oauth2/authorize?",
      "https://cognito-idp.eu-central-1.amazonaws.com/eu-central-1_Ab1"
      Providers.keycloak "https://id.example/" "main", "https://id.example/realms/main/protocol/openid-connect/auth?", "https://id.example/realms/main" ]

let flow =
    testList "SignIn.flow" [
        testCase "the S256 challenge of RFC 7636, appendix B" <| fun () ->
            let octets = [| 116uy; 24uy; 223uy; 180uy; 151uy; 153uy; 224uy; 37uy; 79uy; 250uy; 96uy; 125uy; 216uy; 173uy; 187uy; 186uy; 22uy; 212uy; 37uy; 77uy; 105uy; 214uy; 191uy; 240uy; 91uy; 88uy; 5uy; 88uy; 83uy; 132uy; 141uy; 121uy |]
            Expect.equal (SignIn.challenge (Base64.encodeUrl octets)) "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" "challenge"
        testCase "the authorization request: state, nonce, challenge, scopes, fresh random values" <| fun () ->
            let ports = fst (fake (fun _ -> Error "none"))
            let pending, url = SignIn.start ports (client Providers.google |> Client.scope [ "email"; "offline_access" ] |> Client.param "prompt" "consent")
            Expect.equal (field "response_type" url, field "client_id" url, field "redirect_uri" url) (Some "code", Some "app", Some redirect) "client"
            Expect.equal (field "scope" url) (Some "openid profile email offline_access") "scopes, each once"
            Expect.equal (field "state" url, field "nonce" url) (Some pending.State, Some pending.Nonce) "state and nonce"
            Expect.equal (field "code_challenge" url, field "code_challenge_method" url) (Some(SignIn.challenge pending.Verifier), Some "S256") "PKCE"
            Expect.equal (field "prompt" url) (Some "consent") "parameter"
            Expect.equal (pending.State.Length, pending.Nonce.Length, pending.Verifier.Length, pending.State <> pending.Nonce) (22, 22, 43, true) "random"
            Expect.equal pending.Expires (now + 600L) "ten minutes"
        testCase "a public client always uses PKCE and sends no secret" <| fun () ->
            let app = Client.create Providers.linkedin "app" Public redirect
            Expect.isTrue ((field "code_challenge" (snd (SignIn.start silent app))).IsSome) "challenge"
            let answer, sent = signInWith app "https://www.linkedin.com/oauth" []
            value answer |> ignore
            Expect.equal (field "client_secret" ("?" + sent.[0].Body), (field "code_verifier" ("?" + sent.[0].Body)).IsSome) (None, true) "body"
        testCase "each OpenID Connect provider: its address, the code exchanged, the person read" <| fun () ->
            for provider, authorize, issuer in openIdProviders do
                let app = client provider
                Expect.isTrue ((snd (SignIn.start silent app)).StartsWith authorize) (provider.Name + ": " + authorize)
                let answer, sent = signInWith app issuer [ "tid", JStr tenant ]
                let signedIn = value answer
                Expect.equal (signedIn.Profile.Provider, signedIn.Profile.Issuer, signedIn.Profile.Subject) (provider.Name, issuer, "u-1") provider.Name
                Expect.equal (signedIn.Profile.Email, signedIn.Profile.Name) (Some "ada@example.org", Some "Ada Lovelace") provider.Name
                Expect.equal (signedIn.Tokens.Access, signedIn.Tokens.Refresh, signedIn.Tokens.ExpiresIn) ("at", Some "rt", Some 3600) provider.Name
                Expect.equal (sent.Count, sent.[0].Verb, header "content-type" sent.[0]) (1, "POST", Some "application/x-www-form-urlencoded") provider.Name
                Expect.equal (field "grant_type" ("?" + sent.[0].Body), field "code" ("?" + sent.[0].Body)) (Some "authorization_code", Some "c0de") provider.Name
        testCase "the secret goes in the body, or in Basic authentication where the provider wants it" <| fun () ->
            let _, google = signInWith (client Providers.google) "accounts.google.com" []
            Expect.equal (field "client_secret" ("?" + google.[0].Body), header "authorization" google.[0]) (Some "s3cret", None) "body"
            let _, okta = signInWith (client (Providers.okta "t.okta.com" None)) "https://t.okta.com" []
            Expect.equal (field "client_secret" ("?" + okta.[0].Body), header "authorization" okta.[0]) (None, Some("Basic " + Base64.encode (Encoding.UTF8.GetBytes "app:s3cret"))) "basic"
        testCase "a thin ID token is completed by userinfo, which must be about the same subject" <| fun () ->
            let thin (subject: string) =
                signIn (client (Providers.okta "t.okta.com" None)) [] (fun pending url ->
                    if url.EndsWith "/userinfo" then ok [ "sub", JStr subject; "email", JStr "ada@example.org"; "name", JStr "Ada" ]
                    else tokenAnswer (token (claims "https://t.okta.com" pending.Nonce [ "email", JNull; "name", JNull ] |> List.filter (fun (_, v) -> v <> JNull))))
            let answer, sent = thin "u-1"
            Expect.equal ((value answer).Profile.Email, header "authorization" sent.[1]) (Some "ada@example.org", Some "Bearer at") "completed"
            Expect.equal (fst (thin "u-2") |> Result.map ignore) (Error(Invalid "userinfo is about somebody else")) "another subject"
    ]

let private refused (changes: (string * Json) list) (reason: string) =
    let answer, _ = signInWith (client Providers.google) "https://accounts.google.com" changes
    Expect.equal (Result.map ignore answer) (Error(Invalid("ID token: " + reason))) reason

let refusals =
    testList "SignIn.refusals" [
        testCase "an ID token that is not for this sign-in" <| fun () ->
            refused [ "iss", JStr "https://evil.example" ] "the issuer is not the provider's"
            refused [ "aud", JStr "other" ] "it is for another client"
            refused [ "aud", JArr [ JStr "app"; JStr "other" ] ] "another party is authorized"
            refused [ "azp", JStr "other" ] "another party is authorized"
            refused [ "exp", JNum(float (now - 61L)) ] "it has expired"
            refused [ "nbf", JNum(float (now + 61L)) ] "it is not valid yet"
            refused [ "nonce", JStr "replayed" ] "the nonce is not the request's"
            refused [ "sub", JStr "" ] "it has no subject"
        testCase "a callback that does not answer this browser's request sends nothing" <| fun () ->
            let app = client Providers.google
            let pending, _ = SignIn.start silent app
            let ports, sent = fake (fun _ -> Error "none")
            let answer (p: Pending) (callback: (string * string) list) = run (SignIn.complete ports app p callback) |> Result.map ignore
            let good = [ "state", pending.State; "code", "c" ]
            Expect.equal (answer pending [ "state", "x"; "code", "c" ]) (Error(Forged "the state is not the request's")) "state"
            Expect.equal (answer { pending with Expires = now - 1L } good) (Error(Forged "the sign-in took too long")) "age"
            Expect.equal (answer { pending with Provider = "github" } good) (Error(Forged "the sign-in was started with another provider")) "mix-up"
            Expect.equal (answer pending (("iss", "https://evil.example") :: good)) (Error(Forged "the answer comes from another issuer")) "issuer (RFC 9207)"
            Expect.equal (answer pending [ "state", pending.State; "error", "access_denied" ]) (Error(Refused("access_denied", ""))) "declined"
            Expect.equal (answer pending [ "state", pending.State ]) (Error(Invalid "the callback has no code")) "no code"
            Expect.equal sent.Count 0 "nothing sent"
        testCase "what the token endpoint can say instead" <| fun () ->
            let answer (reply: Result<int * string, string>) = fst (signIn (client Providers.google) [] (fun _ _ -> reply)) |> Result.map ignore
            Expect.equal (answer (Ok(400, """{"error":"invalid_grant","error_description":"used"}"""))) (Error(Refused("invalid_grant", "used"))) "OAuth error"
            Expect.equal (answer (Ok(200, """{"error":"bad_verification_code"}"""))) (Error(Refused("bad_verification_code", ""))) "an error with status 200"
            Expect.equal (answer (Ok(400, """{"error":{"type":"OAuthException","message":"no"}}"""))) (Error(Refused("OAuthException", "no"))) "Facebook"
            Expect.equal (answer (Ok(502, "bad gateway"))) (Error(Http(502, "bad gateway"))) "status"
            Expect.equal (answer (Error "offline")) (Error(Unreachable "offline")) "network"
            Expect.equal (answer (ok [ "access_token", JStr "at" ])) (Error(Invalid "no id_token: is the scope `openid` asked for?")) "no ID token"
        testCase "a pending sign-in sealed for the browser comes back, or not at all" <| fun () ->
            let pending, _ = SignIn.start silent (client Providers.google)
            let sealed' = Pending.seal key pending
            Expect.equal (Pending.unseal key sealed') (Ok pending) "round trip"
            let other = Pending.seal (Array.create 32 8uy) pending
            let forged = Error(Forged "the pending sign-in was not sealed with this key")
            Expect.equal (Pending.unseal key other) forged "another key"
            Expect.equal (Pending.unseal key ("x" + sealed')) forged "changed"
            Expect.equal (Pending.unseal key "") forged "empty"
    ]

let providers =
    testList "SignIn.providers" [
        testCase "Microsoft: which directory may sign in, and when an email counts" <| fun () ->
            let consumers = "9188040d-6c67-4c5b-b112-36a304b66dad"
            let signIn' (who: Tenant) (tid: string) (changes: (string * Json) list) =
                fst (signInWith (client (Providers.microsoft who)) ("https://login.microsoftonline.com/" + tid + "/v2.0") (("tid", JStr tid) :: changes))
            let admitted (who: Tenant) (tid: string) = match signIn' who tid [] with Ok _ -> true | Error _ -> false
            Expect.equal (admitted Common tenant, admitted Common consumers) (true, true) "common"
            Expect.equal (admitted Organizations tenant, admitted Organizations consumers) (true, false) "organizations"
            Expect.equal (admitted Consumers tenant, admitted Consumers consumers) (false, true) "consumers"
            Expect.equal (admitted (Directory tenant) tenant, admitted (Directory tenant) consumers) (true, false) "one directory"
            let spoofed = fst (signInWith (client (Providers.microsoft Common)) ("https://login.microsoftonline.com/" + consumers + "/v2.0") [ "tid", JStr tenant ])
            Expect.isTrue (match spoofed with Error(Invalid _) -> true | _ -> false) "issuer and tid disagree"
            Expect.equal (value (signIn' Common tenant [])).Profile.EmailVerified false "email_verified means nothing here"
            Expect.equal (value (signIn' Common tenant [ "xms_edov", JBool true ])).Profile.EmailVerified true "xms_edov"
        testCase "Google Workspace: the claim hd, not the hint" <| fun () ->
            let app = client (Providers.googleWorkspace "example.org")
            Expect.equal (field "hd" (snd (SignIn.start silent app))) (Some "example.org") "hint"
            Expect.isTrue (match fst (signInWith app "https://accounts.google.com" [ "hd", JStr "example.org" ]) with Ok _ -> true | _ -> false) "inside"
            Expect.equal (fst (signInWith app "https://accounts.google.com" []) |> Result.map ignore) (Error(Invalid "ID token: the account is not of example.org")) "outside"
        testCase "Apple: a signed secret for the exchange, a posted form, the name only there" <| fun () ->
            let mutable signed = ""
            let sign (data: byte[]) : Step<byte[]> =
                signed <- Encoding.UTF8.GetString data
                Steps.ok [| 1uy; 2uy; 3uy |]
            let app = Client.create Providers.apple "com.example.web" (Providers.appleSecret "TEAM" "KID" "com.example.web" sign) redirect
            let url = snd (SignIn.start silent app)
            Expect.equal (field "response_mode" url, field "scope" url, field "code_challenge" url) (Some "form_post", Some "openid name email", None) "request"
            let posted = [ "user", """{"name":{"firstName":"Grace","lastName":"Hopper"},"email":"not@trusted.example"}""" ]
            let answer, sent =
                signIn app posted (fun pending _ ->
                    tokenAnswer (token (claims "https://appleid.apple.com" pending.Nonce [ "aud", JStr "com.example.web"; "email_verified", JStr "true" ])))
            let profile = (value answer).Profile
            Expect.equal (profile.Name, profile.Email, profile.EmailVerified) (Some "Grace Hopper", Some "ada@example.org", true) "name from the form, email from the token"
            Expect.equal (field "client_secret" ("?" + sent.[0].Body)) (Some(signed + ".AQID")) "secret"
            let secret = value (Jwt.unverified (signed + ".AQID"))
            Expect.equal (Claims.text "iss" secret, Claims.text "sub" secret, Claims.text "aud" secret) (Some "TEAM", Some "com.example.web", Some "https://appleid.apple.com") "claims"
            Expect.equal (Claims.number "exp" secret) (Some(now + 300L)) "five minutes"
        testCase "GitHub: the verified primary address, else the unverified one of the profile" <| fun () ->
            let person (emails: Result<int * string, string>) =
                signIn (client Providers.github) [] (fun _ url ->
                    if url.EndsWith "/access_token" then ok [ "access_token", JStr "gho" ]
                    elif url.EndsWith "/user" then ok [ "id", JNum 583231.0; "login", JStr "octocat"; "email", JStr "typed@example.org" ]
                    else emails)
            let answer, sent =
                person (Ok(200, """[{"email":"a@x.org","primary":false,"verified":true},{"email":"b@x.org","primary":true,"verified":true}]"""))
            let profile = (value answer).Profile
            Expect.equal (profile.Subject, profile.Name, profile.Email, profile.EmailVerified) ("583231", Some "octocat", Some "b@x.org", true) "verified"
            Expect.equal (sent.[1].Url, header "user-agent" sent.[1], header "accept" sent.[1]) ("https://api.github.com/user", Some "fsharp-wasm-auth", Some "application/vnd.github+json") "headers"
            let other = (value (fst (person (Ok(403, """{"message":"no scope"}"""))))).Profile
            Expect.equal (other.Email, other.EmailVerified) (Some "typed@example.org", false) "no list"
        testCase "Facebook: the proof of the app secret, no verified email" <| fun () ->
            let answer, sent =
                signIn (client Providers.facebook) [] (fun _ url ->
                    if url.IndexOf "/me?" >= 0 then
                        Ok(200, """{"id":"10","name":"Ada","email":"ada@example.org","picture":{"data":{"url":"https://img.example/a.jpg"}}}""")
                    else ok [ "access_token", JStr "fb" ])
            let profile = (value answer).Profile
            Expect.equal (profile.Subject, profile.Picture, profile.EmailVerified) ("10", Some "https://img.example/a.jpg", false) "person"
            let proof = Sha256.toHex (Sha256.hmac (Encoding.UTF8.GetBytes "s3cret") (Encoding.UTF8.GetBytes "fb"))
            Expect.equal (field "appsecret_proof" sent.[1].Url, sent.[1].Url.StartsWith "https://graph.facebook.com/v27.0/me?") (Some proof, true) "proof"
        testCase "new tokens: the refresh token stays where it is not rotated" <| fun () ->
            let ports, sent = fake (fun _ -> ok [ "access_token", JStr "at2" ])
            let given = value (run (SignIn.refresh ports (client Providers.google) "rt1"))
            Expect.equal (given.Access, given.Refresh) ("at2", Some "rt1") "kept"
            Expect.equal (field "grant_type" ("?" + sent.[0].Body), field "refresh_token" ("?" + sent.[0].Body)) (Some "refresh_token", Some "rt1") "request"
        testCase "signing out at the provider" <| fun () ->
            let out (provider: Provider) = SignIn.logout (client provider) "https://app.example/" (Some "idt")
            let back = "https%3A%2F%2Fapp.example%2F"
            Expect.equal (out (Providers.auth0 "t.auth0.com")) (Some("https://t.auth0.com/v2/logout?client_id=app&returnTo=" + back)) "auth0"
            Expect.equal (out (Providers.cognito "c.example" "eu-west-1_x")) (Some("https://c.example/logout?client_id=app&logout_uri=" + back)) "cognito"
            Expect.equal (out (Providers.keycloak "http://localhost:8080" "r")) (Some("http://localhost:8080/realms/r/protocol/openid-connect/logout?client_id=app&post_logout_redirect_uri=" + back + "&id_token_hint=idt")) "keycloak"
            Expect.equal (out Providers.google, out Providers.github) (None, None) "none"
        testCase "forms: plus, percent, a value with '='" <| fun () ->
            Expect.equal (Form.decode "?a=1+2&b=%C3%A9%2B&c=x=y&d&=") [ "a", "1 2"; "b", "é+"; "c", "x=y"; "d", ""; "", "" ] "decoded"
            Expect.equal (Form.encode [ "a b", "&=+é" ]) "a%20b=%26%3D%2B%C3%A9" "encoded"
    ]

// ── an ID token from somewhere else: the signature, the keys, then the claims ──

/// A key of a set as a provider lists it; `n` of 256 bytes is the least RSA key that counts.
let private rsa (kid: string) (more: (string * Json) list) =
    JObj([ "kty", JStr "RSA"; "kid", JStr kid; "n", JStr(Base64.encodeUrl (Array.create 256 1uy)); "e", JStr "AQAB" ] @ more)

/// A network that publishes `published.Value` as the key set, a clock that can be moved, and a verifier that says `answer.Value`.
type private Provided() =
    let published = ref [ rsa "k1" [] ]
    let clock = ref now
    let answer : Result<bool, string> ref = ref (Ok true)
    let fetched = ResizeArray<string>()
    let asked = ResizeArray<string * string * string * string>()
    let keys = SigningKeys()
    member _.Published = published
    member _.Clock = clock
    member _.Answer = answer
    member _.Fetched = fetched
    member _.Asked = asked
    member _.Verify(app: Client, nonce: string option, token: string) : Result<Profile, AuthError> =
        let ports =
            { silent with
                Send =
                    fun _ url _ _ k ->
                        fetched.Add url
                        k (ok [ "keys", JArr published.Value ])
                Now = fun () -> clock.Value }
        let verify : Verify =
            fun algorithm jwk signed signature k ->
                asked.Add((algorithm, jwk, signed, signature))
                k answer.Value
        run (IdToken.verify ports verify keys app nonce token)

let private idToken (header: (string * Json) list) (changes: (string * Json) list) =
    Jwt.signingInput (JObj header) (JObj(claims "https://accounts.google.com" "n-1" changes)) + ".c2ln"

let private signedBy (kid: string) = idToken [ "alg", JStr "RS256"; "kid", JStr kid ] []

let private refusedAs (reason: string) (result: Result<Profile, AuthError>) =
    match result with
    | Error(Invalid given) -> Expect.equal given reason "reason"
    | Error e -> failwith (describe e)
    | Ok _ -> failwith ("accepted, expected: " + reason)

let signatures =
    testList "ID tokens from elsewhere" [
        testCase "a good one: the provider's key is asked about exactly what was signed" <| fun () ->
            let p = Provided()
            let token = signedBy "k1"
            let profile = value (p.Verify(client Providers.google, Some "n-1", token))
            Expect.equal (profile.Subject, profile.Email, profile.EmailVerified) ("u-1", Some "ada@example.org", true) "person"
            Expect.equal (List.ofSeq p.Fetched) [ "https://www.googleapis.com/oauth2/v3/certs" ] "the provider's keys"
            let algorithm, jwk, signed, signature = p.Asked.[0]
            Expect.equal (algorithm, signed + "." + signature) ("RS256", token) "what was asked"
            Expect.equal (Json.tryParse jwk) (Some(rsa "k1" [])) "the key"
        testCase "a signature that does not hold, or cannot be checked: nothing is believed" <| fun () ->
            let p = Provided()
            p.Answer.Value <- Ok false
            refusedAs "ID token: the signature is not the provider's" (p.Verify(client Providers.google, None, signedBy "k1"))
            p.Answer.Value <- Error "no crypto here"
            refusedAs "ID token: the signature could not be checked: no crypto here" (p.Verify(client Providers.google, None, signedBy "k1"))
        testCase "the token chooses no algorithm: none, HS256, ES256 and crit are refused before anything is asked" <| fun () ->
            let p = Provided()
            let headers =
                [ [ "alg", JStr "none" ]; [ "alg", JStr "HS256" ]; [ "alg", JStr "ES256" ]; []
                  [ "alg", JStr "RS256"; "crit", JArr [ JStr "exp" ] ] ]
            for header in headers do
                refusedAs "ID token: not signed the way the provider signs" (p.Verify(client Providers.google, None, idToken header []))
            Expect.equal (p.Fetched.Count, p.Asked.Count) (0, 0) "nothing asked"
        testCase "the claims count after the signature: another audience, another nonce" <| fun () ->
            let p = Provided()
            let token = idToken [ "alg", JStr "RS256"; "kid", JStr "k1" ] [ "aud", JStr "other" ]
            refusedAs "ID token: it is for another client" (p.Verify(client Providers.google, None, token))
            refusedAs "ID token: the nonce is not the request's" (p.Verify(client Providers.google, Some "n-2", signedBy "k1"))
        testCase "keys are kept a day; an unknown one fetches again, but not within a minute" <| fun () ->
            let p = Provided()
            let app = client Providers.google
            let after (seconds: int64) = p.Clock.Value <- p.Clock.Value + seconds
            let fresh (kid: string) =
                idToken [ "alg", JStr "RS256"; "kid", JStr kid ] [ "exp", JNum(float (p.Clock.Value + 300L)) ]
            value (p.Verify(app, None, fresh "k1")) |> ignore
            value (p.Verify(app, None, fresh "k1")) |> ignore
            Expect.equal p.Fetched.Count 1 "kept"
            p.Published.Value <- [ rsa "k2" [] ]
            after 59L
            refusedAs "ID token: the provider has no such key" (p.Verify(app, None, fresh "k2"))
            Expect.equal p.Fetched.Count 1 "not within a minute"
            after 1L
            value (p.Verify(app, None, fresh "k2")) |> ignore
            Expect.equal p.Fetched.Count 2 "rotated"
            after 86400L
            value (p.Verify(app, None, fresh "k2")) |> ignore
            Expect.equal p.Fetched.Count 3 "a day old"
        testCase "keys that do not fit: for encryption, another algorithm, too small, another kind" <| fun () ->
            let small = JObj [ "kty", JStr "RSA"; "kid", JStr "k1"; "n", JStr(Base64.encodeUrl (Array.create 128 1uy)); "e", JStr "AQAB" ]
            let unfit = [ rsa "k1" [ "use", JStr "enc" ]; rsa "k1" [ "alg", JStr "RS512" ]; small; JObj [ "kty", JStr "oct"; "kid", JStr "k1" ] ]
            for key in unfit do
                let p = Provided()
                p.Published.Value <- [ key ]
                refusedAs "ID token: the provider has no such key" (p.Verify(client Providers.google, None, signedBy "k1"))
        testCase "no key named: the only one, not one of two" <| fun () ->
            let p = Provided()
            let token = idToken [ "alg", JStr "RS256" ] []
            value (p.Verify(client Providers.google, None, token)) |> ignore
            let two = Provided()
            two.Published.Value <- [ rsa "k1" []; rsa "k2" [] ]
            refusedAs "ID token: it names no key and the provider has several" (two.Verify(client Providers.google, None, token))
        testCase "a provider without ID tokens" <| fun () ->
            refusedAs "github gives no ID token" (Provided().Verify(client Providers.github, None, signedBy "k1"))
    ]

let suites : Test list = [ flow; refusals; providers; signatures ]
