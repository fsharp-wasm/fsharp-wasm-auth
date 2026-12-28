/// Identities, capabilities, the tokens of an application's own and the gate before its handlers: the tests of the backend's `FSharp.Wasm.Auth`, moved here with its code, and what
/// the portable version adds.  Under .NET and as WebAssembly GC.
module FSharp.Wasm.Auth.Tests.AccessTests

open System.Text
open Wasmecto
open FSharp.Wasm.Data
open FSharp.Wasm.Auth

let private now = 1_800_000_000L
let private key (c: char) = Encoding.UTF8.GetBytes(System.String(c, 32))
let private secret = key 'k'

let private jwt (key: byte[]) (issuer: string option) (audience: string option) =
    JwtTokenProvider(key, issuer, audience, fun () -> now) :> ITokenProvider

let private claimsOf (role: string) (seconds: int64) : TokenPayload =
    { Subject = "ada"
      Claims = Map.ofList [ ClaimTypes.Role, role; "exp", "9999999999" ]
      IssuedAt = now
      ExpiresAt = now + seconds
      Issuer = None
      TokenId = "t1" }

let private roles (names: string list) =
    Identity.create "sub" [ for name in names -> { Type = ClaimTypes.Role; Value = name } ] "jwt"

let private refusal (result: Result<TokenPayload, string>) =
    match result with
    | Error reason -> reason
    | Ok payload -> "accepted: " + payload.Subject

let private encoded (text: string) = Base64.encodeUrl (Encoding.UTF8.GetBytes text)

/// A token signed with the key whatever its header and claims say.
let private signed (header: string) (claims: string) =
    let input = encoded header + "." + encoded claims
    input + "." + Base64.encodeUrl (Sha256.hmac secret (Encoding.UTF8.GetBytes input))

let identities =
    testList "Auth.identity" [
        testCase "anonymous and created identities, roles and claims" <| fun () ->
            Expect.equal Identity.anonymous.IsAuthenticated false "anonymous"
            let identity = Identity.create "sub123" [ { Type = "email"; Value = "a@b.com" } ] "jwt"
            Expect.equal (identity.IsAuthenticated, identity.Subject) (true, "sub123") "created"
            Expect.equal (Identity.hasClaim "email" "a@b.com" identity, Identity.hasClaim "email" "x@b.com" identity) (true, false) "claim"
            let two = roles [ "admin"; "editor" ]
            Expect.equal (Identity.hasRole "admin" two, Identity.hasRole "owner" two) (true, false) "role"
            Expect.equal (Identity.getRoles two) [ "admin"; "editor" ] "roles"
        testCase "an exp claim in the past" <| fun () ->
            let at (value: string) = Identity.create "s" [ { Type = ClaimTypes.Exp; Value = value } ] "jwt"
            Expect.equal (Identity.isExpired 100L (at "99"), Identity.isExpired 100L (at "100"), Identity.isExpired 100L (at "x"), Identity.isExpired 100L (roles [])) (true, false, false, false) "expired"
            Expect.equal (Identity.isExpired 10_000_000_000L (at "9999999999"), Identity.isExpired now (at "9999999999")) (true, false) "beyond 2038"
        testCase "capabilities: roles, claims, predicates and their combinations" <| fun () ->
            let editor = roles [ "editor" ]
            Expect.equal (CapabilityGuard.check (HasRole "admin") Identity.anonymous) ChallengeRequired "anonymous"
            Expect.equal (CapabilityGuard.require "editor" editor) Authorized "role"
            Expect.equal (CapabilityGuard.require "admin" editor) (Denied "Missing required role 'admin'") "no role"
            Expect.equal (CapabilityGuard.requireAny [ "admin"; "editor" ] editor) Authorized "any"
            Expect.equal (CapabilityGuard.requireAny [ "admin"; "owner" ] editor) (Denied "None of the required capabilities were satisfied") "none"
            Expect.equal (CapabilityGuard.requireAll [ "admin"; "editor" ] (roles [ "admin"; "editor" ])) Authorized "all"
            Expect.equal (CapabilityGuard.requireAll [ "admin"; "editor" ] editor) (Denied "Missing required role 'admin'") "one missing"
            Expect.equal (CapabilityGuard.check (Custom(fun i -> i.Subject = "sub")) editor) Authorized "predicate"
            Expect.equal (CapabilityGuard.check (HasClaim("tid", "1")) editor) (Denied "Missing required claim 'tid' = '1'") "claim"
    ]

let tokens =
    testList "Auth.tokens" [
        testCase "a signed token is read back, and a claim does not stand in for the expiry" <| fun () ->
            let provider = jwt secret (Some "issuer") (Some "api")
            match provider.Validate(provider.Generate(claimsOf "admin" 300L)) with
            | Ok payload ->
                Expect.equal (payload.Subject, payload.Issuer, payload.TokenId) ("ada", Some "issuer", "t1") "registered"
                Expect.equal (Map.toList payload.Claims) [ ClaimTypes.Role, "admin" ] "custom"
                Expect.equal (payload.IssuedAt, payload.ExpiresAt) (now, now + 300L) "times"
            | Error reason -> failwith reason
        testCase "a token that was changed, unsigned or signed by another is refused" <| fun () ->
            let provider = jwt secret None None
            let parts = (provider.Generate(claimsOf "reader" 300L)).Split('.')
            let admin = encoded ("""{"sub":"ada","role":"admin","exp":""" + string (now + 300L) + "}")
            Expect.equal (refusal (provider.Validate(parts.[0] + "." + admin + "." + parts.[2]))) "Wrong signature" "changed"
            Expect.equal (refusal (provider.Validate(encoded """{"alg":"none"}""" + "." + admin + "."))) "Wrong signature" "unsigned"
            Expect.equal (refusal (provider.Validate((jwt (key 'x') None None).Generate(claimsOf "admin" 300L)))) "Wrong signature" "another key"
            for junk in [ ""; "a"; "a.b"; "a.b.c"; "!.!.!"; "a.b.c.d"; encoded "ada|role=admin|0|9999999999|" ] do
                Expect.equal ((provider.Validate junk |> Result.map ignore) <> Ok()) true junk
        testCase "only HS256 without crit, one member a name, and claims an application can read" <| fun () ->
            let provider = jwt secret None None
            let claims = """{"sub":"ada","exp":1800000300}"""
            let header = """{"alg":"HS256"}"""
            Expect.equal (refusal (provider.Validate(signed header claims))) "accepted: ada" "the form that passes"
            Expect.equal (refusal (provider.Validate(signed """{"alg":"HS512"}""" claims))) "Token is not HS256" "algorithm"
            Expect.equal (refusal (provider.Validate(signed """{"alg":"HS256","crit":["x"]}""" claims))) "Token is not HS256" "crit"
            Expect.equal (refusal (provider.Validate(signed header """{"sub":"ada","sub":"eve","exp":1800000300}"""))) "Not a token" "a name twice"
            Expect.equal (refusal (provider.Validate(signed header "[1]"))) "Not a token" "not an object"
            Expect.equal (refusal (provider.Validate(signed header """{"exp":1800000300}"""))) "Token has no subject" "no subject"
            Expect.equal (refusal (provider.Validate(signed header """{"sub":"ada","exp":"1800000300"}"""))) "Token has no expiry" "expiry as a text"
            Expect.equal (refusal (provider.Validate(signed header """{"sub":"ada","exp":1e300}"""))) "Token has no expiry" "expiry out of range"
        testCase "a token out of its time, issuer or audience is refused" <| fun () ->
            let provider = jwt secret (Some "issuer") (Some "api")
            let by (other: ITokenProvider) = refusal (provider.Validate(other.Generate(claimsOf "admin" 300L)))
            Expect.equal (refusal (provider.Validate(provider.Generate(claimsOf "admin" 0L)))) "Token has expired" "expired"
            Expect.equal (by (jwt secret (Some "other") (Some "api"))) "Token is of another issuer" "issuer"
            Expect.equal (by (jwt secret (Some "issuer") (Some "other"))) "Token is for another audience" "audience"
            Expect.equal (by (jwt secret (Some "issuer") None)) "Token is for another audience" "no audience"
            let later = """{"sub":"ada","exp":1800000300,"nbf":1800000001,"iss":"issuer","aud":["x","api"]}"""
            Expect.equal (refusal (provider.Validate(signed """{"alg":"HS256"}""" later))) "Token is not valid yet" "nbf"
        testCase "a key below 32 bytes is no key" <| fun () ->
            let accepted =
                try
                    jwt (Encoding.UTF8.GetBytes "short") None None |> ignore
                    true
                with _ -> false
            Expect.equal accepted false "short"
        testCase "a sealed pending sign-in is no session token" <| fun () ->
            let pending = { Provider = "google"; State = "s"; Nonce = "n"; Verifier = "v"; Expires = now + 600L }
            let provider = jwt secret None None
            Expect.equal (refusal (provider.Validate(Pending.seal secret pending))) "Token has no subject" "not a session"
            Expect.equal (Pending.unseal secret (provider.Generate(claimsOf "admin" 300L))) (Error(Forged "the pending sign-in was not sealed with this key")) "not pending"
        testCase "the cache verifies once, forgets what expired and what is invalidated" <| fun () ->
            let mutable clock = now
            let mutable verified = 0
            let provider = JwtTokenProvider(secret, None, None, fun () -> clock) :> ITokenProvider
            let counting =
                { new ITokenProvider with
                    member _.Validate(token) =
                        verified <- verified + 1
                        provider.Validate token
                    member _.Generate(payload) = provider.Generate payload }
            let cache = TokenCache(fun () -> clock)
            let cached = cache.Around counting
            let token = cached.Generate(claimsOf "admin" 300L)
            cached.Validate token |> ignore
            cached.Validate token |> ignore
            Expect.equal (verified, cache.CacheSize) (1, 1) "once"
            cache.Invalidate token
            cached.Validate token |> ignore
            Expect.equal verified 2 "after invalidate"
            clock <- now + 300L
            Expect.equal (refusal (cached.Validate token), cache.CacheSize) ("Token has expired", 0) "expired"
    ]

let gate =
    testList "Auth.gate" [
        testCase "only signed tokens pass, and the policy decides" <| fun () ->
            let provider = jwt secret None None
            let status (gate: Gate) (token: string option) =
                let headers =
                    match token with
                    | Some t -> [ "Authorization", "Bearer " + t ]
                    | None -> []
                Gate.protect gate id (fun refusal -> refusal.Status) (fun _ _ -> 200) headers
            let token (role: string) = Some(provider.Generate(claimsOf role 300L))
            let openGate = Gate.create provider
            Expect.equal (status openGate (Some "forged"), status openGate (token "reader"), status openGate None) (401, 200, 200) "no policy"
            let admins = openGate |> Gate.require (HasRole "admin")
            Expect.equal (status admins None, status admins (token "reader"), status admins (token "admin")) (401, 403, 200) "policy"
        testCase "the principal, the challenge header, a token in a cookie" <| fun () ->
            let provider = jwt secret None None
            let token = provider.Generate(claimsOf "admin" 300L)
            let cookies = { Gate.create provider with Extract = Gate.cookie "session" }
            match Gate.authorize cookies [ "cookie", "a=1; session=" + token + "; b=2" ] with
            | Ok principal -> Expect.equal (principal.Identity.Subject, Identity.getRoles principal.Identity, principal.Token.IsSome) ("ada", [ "admin" ], true) "principal"
            | Error refusal -> failwith refusal.Reason
            Expect.equal (Gate.cookie "session" [ "Cookie", "sessionx=1" ], Gate.bearer [ "authorization", "Basic abc" ]) (None, None) "not there"
            match Gate.authorize (Gate.create provider) [ "authorization", "bearer nonsense" ] with
            | Error refusal -> Expect.equal (refusal.Status, refusal.Headers) (401, [ "www-authenticate", "Bearer" ]) "challenge"
            | Ok _ -> failwith "accepted nonsense"
    ]

let suites : Test list = [ identities; tokens; gate ]
