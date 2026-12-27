namespace FSharp.Wasm.Auth

open System.Text
open FSharp.Wasm.Api
open FSharp.Wasm.Data

/// `application/x-www-form-urlencoded`: queries, form bodies and callbacks.
module Form =
    let encode (fields: (string * string) list) : string =
        fields |> List.map (fun (name, value) -> Url.encode name + "=" + Url.encode value) |> String.concat "&"

    /// The fields of a query (with or without its `?`) or of a form body: how a callback arrives.
    let decode (text: string) : (string * string) list =
        let part (s: string) = Url.decode (s.Replace("+", " "))
        let body = if text.StartsWith "?" then text.Substring 1 else text
        body.Split('&')
        |> Array.filter (fun pair -> pair <> "")
        |> Array.map (fun pair ->
            let at = pair.IndexOf '='
            if at < 0 then part pair, "" else part (pair.Substring(0, at)), part (pair.Substring(at + 1)))
        |> List.ofArray

    /// The address with the fields as its query.
    let query (url: string) (fields: (string * string) list) : string =
        url + (if url.IndexOf '?' < 0 then "?" else "&") + encode fields

/// Reading what a provider says: claims of a token, fields of an answer.
module Claims =
    let text (name: string) (claims: Json) : string option =
        match Json.field name claims with
        | Some(JStr s) when s <> "" -> Some s
        | _ -> None

    /// `true`, or "true" as Apple and Cognito write it.
    let flag (name: string) (claims: Json) : bool =
        match Json.field name claims with
        | Some(JBool b) -> b
        | Some(JStr "true") -> true
        | _ -> false

    let number (name: string) (claims: Json) : int64 option =
        match Json.field name claims with
        | Some(JNum n) -> Some(int64 n)
        | _ -> None

/// Compact JSON Web Signatures (RFC 7515).
module Jwt =
    let private part (json: Json) = Base64.encodeUrl (Encoding.UTF8.GetBytes(Json.stringify json))

    /// What is signed: header and payload, each as base64url.
    let signingInput (header: Json) (payload: Json) : string = part header + "." + part payload

    /// The claims of a token, NOT verified: only for a token that came from the token endpoint over TLS (OpenID Connect Core 3.1.3.7, rule 6).
    let unverified (token: string) : Result<Json, AuthError> =
        let parts = token.Split('.')
        let bytes = if parts.Length = 3 then Base64.decodeUrl parts.[1] else None
        match bytes |> Option.bind (fun b -> Json.tryParse (Encoding.UTF8.GetString b)) with
        | Some(JObj fields) -> Ok(JObj fields)
        | _ -> Error(Invalid "not a JSON Web Token")

module internal Http =
    /// An OAuth error (RFC 6749 5.2), or the object Facebook sends instead.  GitHub sends errors with status 200.
    let private refusal (answer: Json) : AuthError option =
        match Json.field "error" answer with
        | Some(JStr code) -> Some(Refused(code, Json.stringOr "error_description" "" answer))
        | Some(JObj fields) -> Some(Refused(Json.stringOr "type" "error" (JObj fields), Json.stringOr "message" "" (JObj fields)))
        | _ -> None

    let private read (url: string) (status: int) (body: string) : Result<Json, AuthError> =
        let answer = Json.tryParse body
        match answer |> Option.bind refusal with
        | Some error -> Error error
        | None when status < 200 || status >= 300 -> Error(Http(status, body))
        | None ->
            match answer with
            | Some json -> Ok json
            | None -> Error(Invalid(url + " did not answer with JSON"))

    let json (ports: Ports) (verb: string) (url: string) (headers: (string * string) list) (body: string) : Step<Json> =
        let accept = if headers |> List.exists (fun (name, _) -> name = "accept") then [] else [ "accept", "application/json" ]
        fun k ->
            ports.Send verb url (accept @ headers) body (fun answer ->
                k (
                    match answer with
                    | Error reason -> Error(Unreachable reason)
                    | Ok(status, text) -> read url status text
                ))

    /// GET with an access token (RFC 6750).
    let get (ports: Ports) (url: string) (accessToken: string) (headers: (string * string) list) : Step<Json> =
        json ports "GET" url (("authorization", "Bearer " + accessToken) :: headers) ""
