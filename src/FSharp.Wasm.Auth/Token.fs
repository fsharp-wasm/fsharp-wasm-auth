namespace FSharp.Wasm.Auth

open FSharp.Wasm.Data

/// What a token of an application's own says.
type TokenPayload =
    { Subject: string
      /// Claims with a text value, beyond the registered ones.
      Claims: Map<string, string>
      /// Seconds since 1970-01-01 UTC.
      IssuedAt: int64
      ExpiresAt: int64
      Issuer: string option
      /// For revocation; "" when there is none.
      TokenId: string }

type ITokenProvider =
    abstract Validate: token: string -> Result<TokenPayload, string>
    abstract Generate: payload: TokenPayload -> string

module internal TokenClaims =
    let private registered = [ "sub"; "iss"; "aud"; "exp"; "nbf"; "iat"; "jti" ]

    let read (now: int64) (issuer: string option) (audience: string option) (claims: Json) : Result<TokenPayload, string> =
        match Claims.text "sub" claims, Claims.number "exp" claims with
        | None, _ -> Error "Token has no subject"
        | _, None -> Error "Token has no expiry"
        | _, Some expires when expires <= now -> Error "Token has expired"
        | _ when Claims.number "nbf" claims |> Option.exists (fun from -> from > now) -> Error "Token is not valid yet"
        | _ when issuer.IsSome && Claims.text "iss" claims <> issuer -> Error "Token is of another issuer"
        | _ when audience |> Option.exists (fun a -> not (List.contains a (Claims.audiences claims))) -> Error "Token is for another audience"
        | Some subject, Some expires ->
            let custom =
                match claims with
                | JObj fields ->
                    fields
                    |> List.choose (fun (name, value) ->
                        match value with
                        | JStr text when not (List.contains name registered) -> Some(name, text)
                        | _ -> None)
                | _ -> []
            Ok
                { Subject = subject
                  Claims = Map.ofList custom
                  IssuedAt = defaultArg (Claims.number "iat" claims) 0L
                  ExpiresAt = expires
                  Issuer = Claims.text "iss" claims
                  TokenId = defaultArg (Claims.text "jti" claims) "" }

    let write (issuer: string option) (audience: string option) (payload: TokenPayload) : Json =
        let optional (name: string) (value: string option) =
            match value with
            | Some text -> [ name, JStr text ]
            | None -> []
        JObj(
            [ "sub", JStr payload.Subject; "iat", JNum(float payload.IssuedAt); "exp", JNum(float payload.ExpiresAt) ]
            @ optional "iss" (payload.Issuer |> Option.orElse issuer)
            @ optional "aud" audience
            @ optional "jti" (if payload.TokenId = "" then None else Some payload.TokenId)
            // a custom claim never stands in for a registered one
            @ (payload.Claims
               |> Map.toList
               |> List.filter (fun (name, _) -> not (List.contains name registered))
               |> List.map (fun (name, value) -> name, JStr value))
        )

/// What a token says, or why it is not taken; the answer comes to a continuation, because the key is asked elsewhere.
type Validate = string -> (Result<TokenPayload, string> -> unit) -> unit

/// The tokens of `JwtTokenProvider`, for an application that does not hold its key (`Sign`, `Check`): same rules, same tokens.  `now`: seconds since 1970.
[<RequireQualifiedAccess>]
module Token =
    let validate (check: Check) (issuer: string option) (audience: string option) (now: unit -> int64) : Validate =
        fun token answer ->
            Jwt.verifyBy check token (Result.bind (fun (_, claims) -> TokenClaims.read (now ()) issuer audience claims) >> answer)

    let issue (sign: Sign) (issuer: string option) (audience: string option) (payload: TokenPayload) (answer: Result<string, string> -> unit) : unit =
        Jwt.signedBy sign "JWT" (TokenClaims.write issuer audience payload) answer

/// HS256 JSON Web Tokens (RFC 7519).  A token is taken only when its signature is the one of this key, its header names HS256 and nothing it must be understood by
/// (`crit`), it has a subject and has not expired, and issuer and audience are the expected ones where they are configured.  `now`: seconds since 1970.
type JwtTokenProvider(key: byte[], issuer: string option, audience: string option, now: unit -> int64) =
    do
        if key.Length < 32 then invalidArg "key" "HS256 needs a key of at least 32 bytes (RFC 7518, 3.2)"

    interface ITokenProvider with
        member _.Validate(token: string) =
            match Jwt.verify key token with
            | Ok(_, claims) -> TokenClaims.read (now ()) issuer audience claims
            | Error reason -> Error reason

        member _.Generate(payload: TokenPayload) = Jwt.sign key "JWT" (TokenClaims.write issuer audience payload)

/// Validated payloads by token, so that a token is verified once; an expired entry goes when it is asked for.
/// The map is immutable and swapped whole: a reader sees a complete one, and of two writers at once one entry may be lost, which is then validated again.
type TokenCache(now: unit -> int64) =
    let mutable entries : Map<string, TokenPayload> = Map.empty

    member _.GetOrValidate(token: string, provider: ITokenProvider) : Result<TokenPayload, string> =
        match Map.tryFind token entries with
        | Some payload when payload.ExpiresAt > now () -> Ok payload
        | _ ->
            entries <- Map.remove token entries
            match provider.Validate token with
            | Ok payload ->
                entries <- Map.add token payload entries
                Ok payload
            | Error reason -> Error reason

    member _.Invalidate(token: string) : unit = entries <- Map.remove token entries
    member _.Clear() : unit = entries <- Map.empty
    member _.CacheSize : int = entries.Count

    /// The provider, with this cache in front of it.
    member this.Around(provider: ITokenProvider) : ITokenProvider =
        { new ITokenProvider with
            member _.Validate(token) = this.GetOrValidate(token, provider)
            member _.Generate(payload) = provider.Generate payload }
