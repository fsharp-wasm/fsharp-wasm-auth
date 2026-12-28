namespace FSharp.Wasm.Auth

/// One claim about a caller.
type Claim =
    { /// A short name or a URI ("role", "email").
      Type: string
      Value: string }

/// The claim names of JWT and OpenID Connect.
[<RequireQualifiedAccess>]
module ClaimTypes =
    [<Literal>]
    let Role = "role"

    [<Literal>]
    let Name = "name"

    [<Literal>]
    let Email = "email"

    [<Literal>]
    let Sub = "sub"

    [<Literal>]
    let Iss = "iss"

    [<Literal>]
    let Aud = "aud"

    [<Literal>]
    let Exp = "exp"

    [<Literal>]
    let Iat = "iat"

    [<Literal>]
    let Jti = "jti"

/// Who is calling: authenticated or anonymous.  (What a provider says about a person at sign-in is a `Profile`.)
type Identity =
    { Subject: string
      Claims: Claim list
      IsAuthenticated: bool
      /// "Bearer", "Cookie", …
      AuthScheme: string }

[<RequireQualifiedAccess>]
module Identity =
    let anonymous : Identity = { Subject = ""; Claims = []; IsAuthenticated = false; AuthScheme = "" }

    let create (subject: string) (claims: Claim list) (scheme: string) : Identity =
        { Subject = subject; Claims = claims; IsAuthenticated = true; AuthScheme = scheme }

    let hasClaim (claimType: string) (claimValue: string) (identity: Identity) : bool =
        identity.Claims |> List.exists (fun c -> c.Type = claimType && c.Value = claimValue)

    let hasRole (role: string) (identity: Identity) : bool = hasClaim ClaimTypes.Role role identity

    let getClaim (claimType: string) (identity: Identity) : string option =
        identity.Claims |> List.tryFind (fun c -> c.Type = claimType) |> Option.map (fun c -> c.Value)

    let getRoles (identity: Identity) : string list =
        identity.Claims |> List.choose (fun c -> if c.Type = ClaimTypes.Role then Some c.Value else None)

    /// Whether an "exp" claim lies before `now` (seconds since 1970); false without one.
    let isExpired (now: int64) (identity: Identity) : bool =
        // as a float: a NumericDate passes 32 bits in 2038, and `parseInt` stops there
        match getClaim ClaimTypes.Exp identity |> Option.bind FSharp.Wasm.Data.Numbers.parseFloat with
        | Some expires -> expires < float now
        | None -> false

/// A named capability that can be granted.
type Capability = { Name: string; Description: string option }

/// What an identity has to satisfy.
type CapabilityCheck =
    | HasRole of string
    | HasClaim of claimType: string * claimValue: string
    | Custom of (Identity -> bool)
    | All of CapabilityCheck list
    | Any of CapabilityCheck list

type AuthorizationResult =
    | Authorized
    | Denied of reason: string
    /// Not authenticated: sign in first.
    | ChallengeRequired

[<RequireQualifiedAccess>]
module CapabilityGuard =
    let rec check (capability: CapabilityCheck) (identity: Identity) : AuthorizationResult =
        let decide (holds: bool) (reason: string) = if holds then Authorized else Denied reason
        if not identity.IsAuthenticated then ChallengeRequired
        else
            match capability with
            | HasRole role -> decide (Identity.hasRole role identity) ("Missing required role '" + role + "'")
            | HasClaim(claimType, claimValue) ->
                decide (Identity.hasClaim claimType claimValue identity) ("Missing required claim '" + claimType + "' = '" + claimValue + "'")
            | Custom predicate -> decide (predicate identity) "Custom authorization check failed"
            | All checks ->
                let failure =
                    checks |> List.tryPick (fun c -> match check c identity with Authorized -> None | refused -> Some refused)
                defaultArg failure Authorized
            | Any checks ->
                decide (checks |> List.exists (fun c -> match check c identity with Authorized -> true | _ -> false)) "None of the required capabilities were satisfied"

    /// The identity has the role.
    let require (role: string) (identity: Identity) : AuthorizationResult = check (HasRole role) identity

    let requireAny (roles: string list) (identity: Identity) : AuthorizationResult = check (Any(List.map HasRole roles)) identity

    let requireAll (roles: string list) (identity: Identity) : AuthorizationResult = check (All(List.map HasRole roles)) identity
