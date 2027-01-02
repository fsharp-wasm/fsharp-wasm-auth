namespace FSharp.Wasm.Auth

open FSharp.Wasm.Api

/// Why there is no answer.
type AuthError =
    /// The provider said no: the person declined, the code was used already, the secret is wrong.
    | Refused of code: string * description: string
    /// The callback does not answer the request this browser made (state, issuer, provider, age).
    | Forged of reason: string
    /// An answer or a token that is not what the protocol says.
    | Invalid of reason: string
    /// A status that is no success, with a body that names no OAuth error.
    | Http of status: int * body: string
    | Unreachable of reason: string

/// What the application brings: the network, the clock and a source of randomness.
[<NoEquality; NoComparison>]
type Ports =
    { /// `Browser.Stores.http` in a browser, `FSharp.Wasm.Store.Files.Http.call` under .NET, a function of its own in a test.
      Send: Transport
      /// Seconds since 1970-01-01 UTC.
      Now: unit -> int64
      /// That many bytes of a cryptographically strong source (`RandomNumberGenerator.GetBytes`, `crypto.getRandomValues`).
      Random: int -> byte[] }

/// Whether `signature` (base64url) over the text `signed` is that of the public key `jwk` (JSON) under `algorithm` (`RS256`, `ES256`): the platform's
/// own cryptography.  `Error`: it could not be asked.  `Host.verify` in a server module, `RSA` and `ECDsa` under .NET.
type Verify = string -> string -> string -> string -> (Result<bool, string> -> unit) -> unit

/// The HS256 signature (base64url) of the application's own key over a text, made where the key is: `Host.secretSign name sealedKey` in a server module,
/// `Hmac256.signer` of `FSharp.Wasm.Secrets` under .NET.  The key does not come here.
type Sign = string -> (Result<string, string> -> unit) -> unit

/// Whether a signature (second) is that of the application's own key over a text (first): `Host.secretVerify name sealedKey`.
type Check = string -> string -> (Result<bool, string> -> unit) -> unit

/// An answer that comes to a continuation, once: a compiled module cannot wait for a promise.
type Step<'T> = (Result<'T, AuthError> -> unit) -> unit

[<RequireQualifiedAccess>]
module Steps =
    let ok (value: 'T) : Step<'T> = fun k -> k (Ok value)
    let ofResult (result: Result<'T, AuthError>) : Step<'T> = fun k -> k result
    /// A part that may be missing: a failure is None.
    let optional (inner: Step<'T>) : Step<'T option> =
        fun k -> inner (fun result -> k (Ok(match result with Ok value -> Some value | Error _ -> None)))

type StepBuilder() =
    member _.Bind(inner: Step<'A>, next: 'A -> Step<'B>) : Step<'B> =
        fun k -> inner (fun result -> match result with Ok value -> next value k | Error e -> k (Error e))
    member _.Return(value: 'T) : Step<'T> = Steps.ok value
    member _.ReturnFrom(inner: Step<'T>) : Step<'T> = inner

[<AutoOpen>]
module StepBuilders =
    /// `step { let! tokens = … }`: one step after the other, the first failure ends it.
    let step = StepBuilder()
