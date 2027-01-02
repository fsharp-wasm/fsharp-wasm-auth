namespace FSharp.Wasm.Auth

/// The caller of a request, and its token when it sent one.
type Principal =
    { Identity: Identity
      Token: TokenPayload option }

/// Why a request is not let through, as the answer to give.
type Refusal =
    { Status: int
      Headers: (string * string) list
      Reason: string }

/// What stands before a handler: who verifies the token, where the token is, what the caller must be.  A value: an application has as many as it needs.
/// Headers are name and value, as `FSharp.Wasm.Server.Request.Headers` has them, so it stands before any host's handlers.
[<NoEquality; NoComparison>]
type Gate =
    { Provider: ITokenProvider
      Extract: (string * string) list -> string option
      /// Some: a request has to carry a token whose identity satisfies it.  None: a request without a token passes as anonymous.
      Policy: CapabilityCheck option }

[<RequireQualifiedAccess>]
module Gate =
    let private header (name: string) (headers: (string * string) list) : string option =
        headers |> List.tryFind (fun (n, _) -> n.ToLowerInvariant() = name) |> Option.map snd

    /// `Authorization: Bearer <token>`.
    let bearer (headers: (string * string) list) : string option =
        header "authorization" headers
        |> Option.bind (fun value ->
            let text = value.Trim()
            if text.ToLowerInvariant().StartsWith "bearer " then Some(text.Substring(7).Trim()) else None)

    /// The cookie of this name.
    let cookie (name: string) (headers: (string * string) list) : string option =
        header "cookie" headers
        |> Option.bind (fun value ->
            value.Split(';')
            |> Array.tryPick (fun segment ->
                let at = segment.IndexOf '='
                if at >= 0 && segment.Substring(0, at).Trim() = name then Some(segment.Substring(at + 1).Trim()) else None))

    /// Bearer tokens, anonymous callers allowed.
    let create (provider: ITokenProvider) : Gate = { Provider = provider; Extract = bearer; Policy = None }

    /// A gate that trusts no token of its own: there is no key, or the tokens are checked by `authorizeThen`.
    let unkeyed : Gate =
        create
            { new ITokenProvider with
                member _.Validate(_) = Error "there is no key to check a token with"
                member _.Generate(_) = "" }

    let require (policy: CapabilityCheck) (gate: Gate) : Gate = { gate with Policy = Some policy }

    let private anonymous : Result<Principal, string> = Ok { Identity = Identity.anonymous; Token = None }

    let private principal (payload: TokenPayload) : Principal =
        let claims = payload.Claims |> Map.toList |> List.map (fun (name, value) -> { Type = name; Value = value })
        { Identity = Identity.create payload.Subject claims "Bearer"; Token = Some payload }

    /// Who is calling; Error: a token was sent and is not valid.
    let verify (gate: Gate) (headers: (string * string) list) : Result<Principal, string> =
        match gate.Extract headers with
        | None -> anonymous
        | Some token -> gate.Provider.Validate token |> Result.map principal

    let private refuse (status: int) (reason: string) : Result<Principal, Refusal> =
        Error
            { Status = status
              Headers = if status = 401 then [ "www-authenticate", "Bearer" ] else []
              Reason = reason }

    let private judge (gate: Gate) (caller: Result<Principal, string>) : Result<Principal, Refusal> =
        match caller with
        | Error reason -> refuse 401 reason
        | Ok principal ->
            match gate.Policy with
            | None -> Ok principal
            | Some policy ->
                match CapabilityGuard.check policy principal.Identity with
                | Authorized -> Ok principal
                | ChallengeRequired -> refuse 401 "Authentication required"
                | Denied reason -> refuse 403 reason

    /// 401 for a token that is not valid; with a policy, 401 without an identity and 403 for one the policy denies.
    let authorize (gate: Gate) (headers: (string * string) list) : Result<Principal, Refusal> = judge gate (verify gate headers)

    /// `authorize` with a check that answers later (`Token.validate`) in place of the gate's provider; the gate says where the token is and what
    /// the caller must be.
    let authorizeThen (validate: Validate) (gate: Gate) (headers: (string * string) list) (answer: Result<Principal, Refusal> -> unit) : unit =
        match gate.Extract headers with
        | None -> answer (judge gate anonymous)
        | Some token -> validate token (Result.map principal >> judge gate >> answer)

    /// The handler behind the gate.  `'Response` is whatever the host answers with (an `Async` of it too).
    let protect
        (gate: Gate)
        (headersOf: 'Request -> (string * string) list)
        (refused: Refusal -> 'Response)
        (handler: Principal -> 'Request -> 'Response)
        (request: 'Request)
        : 'Response =
        match authorize gate (headersOf request) with
        | Ok principal -> handler principal request
        | Error refusal -> refused refusal
