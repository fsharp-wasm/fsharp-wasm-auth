namespace FSharp.Wasm.Auth

open FSharp.Wasm.Data

/// The public keys of the providers as last fetched.  An application holds one for as long as it runs.
type SigningKeys() =
    let mutable fetched : Map<string, int64 * Json list> = Map.empty

    /// The keys behind `url` that `wanted` takes.  A set is good for a day; a key it does not have (a provider rotates them) makes it fetch again,
    /// but not within a minute of the last time, whatever tokens arrive.
    member internal _.Find(ports: Ports, url: string, wanted: Json -> bool) : Step<Json list> =
        fun k ->
            let now = ports.Now()
            let fitting = List.filter wanted
            match Map.tryFind url fetched with
            | Some(at, keys) when now - at < 86400L && (now - at < 60L || not (fitting keys).IsEmpty) -> k (Ok(fitting keys))
            | _ ->
                Http.json ports "GET" url [] "" (fun answer ->
                    k (
                        match answer with
                        | Error e -> Error e
                        | Ok set ->
                            match Json.field "keys" set with
                            | Some(JArr keys) ->
                                fetched <- Map.add url (now, keys) fetched
                                Ok(fitting keys)
                            | _ -> Error(Invalid(url + " is no key set"))
                    ))

/// An ID token that did not come from the token endpoint over TLS: one a native application or another service hands in.
[<RequireQualifiedAccess>]
module IdToken =
    /// Whether a key of a set can have made a signature of this algorithm, under this name.
    let private fits (algorithm: string) (kid: string option) (key: Json) : bool =
        let shaped =
            match algorithm, Claims.text "kty" key with
            // RSA below 2048 bits is no key to trust (RFC 7518, 3.3)
            | "RS256", Some "RSA" -> Claims.text "n" key |> Option.bind Base64.decodeUrl |> Option.exists (fun n -> n.Length >= 256)
            | "ES256", Some "EC" -> Claims.text "crv" key = Some "P-256"
            | _ -> false
        shaped
        && (Claims.text "use" key |> Option.forall ((=) "sig"))
        && (Claims.text "alg" key |> Option.forall ((=) algorithm))
        && (kid.IsNone || Claims.text "kid" key = kid)

    let private signed (verify: Verify) (algorithm: string) (key: Json) (input: string) (signature: string) : Step<unit> =
        fun k ->
            verify algorithm (Json.stringify key) input signature (fun answer ->
                k (
                    match answer with
                    | Ok true -> Ok()
                    | Ok false -> Error(Invalid "ID token: the signature is not the provider's")
                    | Error reason -> Error(Invalid("ID token: the signature could not be checked: " + reason))
                ))

    /// Who the token is about, after its signature (against the provider's published keys) and the rules of OpenID Connect.  `nonce`: what the
    /// application put into the request for this token; `None` only where something else keeps a token from being handed in twice.
    let verify (ports: Ports) (verify: Verify) (keys: SigningKeys) (client: Client) (nonce: string option) (token: string) : Step<Profile> =
        step {
            let! rules =
                Steps.ofResult (
                    match client.Provider.Protocol with
                    | OpenId rules -> Ok rules
                    | OAuth _ -> Error(Invalid(client.Provider.Name + " gives no ID token"))
                )
            let! header, claims, input, signature = Steps.ofResult (Jwt.split token)
            // the provider's rules name the algorithms and the address of the keys: the token chooses neither
            let! algorithm =
                Steps.ofResult (
                    match Claims.text "alg" header with
                    | Some alg when List.contains alg rules.Algorithms && (Json.field "crit" header).IsNone -> Ok alg
                    | _ -> Error(Invalid "ID token: not signed the way the provider signs")
                )
            let kid = Claims.text "kid" header
            let! found = keys.Find(ports, rules.Keys, fits algorithm kid)
            let! key =
                Steps.ofResult (
                    match found with
                    | [ key ] -> Ok key
                    | key :: _ when kid.IsSome -> Ok key
                    | [] -> Error(Invalid "ID token: the provider has no such key")
                    | _ -> Error(Invalid "ID token: it names no key and the provider has several")
                )
            do! signed verify algorithm key input signature
            // nothing of the claims is believed before the signature holds
            do! Steps.ofResult (SignIn.validate (ports.Now()) client.Id rules nonce claims)
            return Provider.profile client.Provider.Name (rules.EmailVerified claims) claims
        }
