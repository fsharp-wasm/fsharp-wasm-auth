/// `Verify` with the cryptography of .NET, against published signatures, and `IdToken.verify` with real keys.  .NET only: a compiled module asks its host.
module FSharp.Wasm.Auth.Tests.VerifierTests

open System
open System.Security.Cryptography
open System.Text
open Wasmecto
open FSharp.Wasm.Data
open FSharp.Wasm.Auth

let private dotnet : Verify =
    fun algorithm jwk signed signature k ->
        let key = Json.tryParse jwk
        let part (name: string) =
            match key |> Option.bind (Claims.text name) |> Option.bind Base64.decodeUrl with
            | Some bytes -> bytes
            | None -> raise (CryptographicException("the key has no " + name))
        k (
            try
                match algorithm, Base64.decodeUrl signature with
                | _, None -> Ok false
                | "RS256", Some given ->
                    use rsa = RSA.Create(RSAParameters(Modulus = part "n", Exponent = part "e"))
                    Ok(rsa.VerifyData(Encoding.ASCII.GetBytes signed, given, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                | "ES256", Some given ->
                    use ec = ECDsa.Create(ECParameters(Curve = ECCurve.NamedCurves.nistP256, Q = ECPoint(X = part "x", Y = part "y")))
                    Ok(ec.VerifyData(Encoding.ASCII.GetBytes signed, given, HashAlgorithmName.SHA256))
                | _ -> Error("no " + algorithm)
            with :? CryptographicException as e ->
                Error e.Message
        )

/// RFC 7515, A.2 and A.3: algorithm, public key, what was signed, the signature.
let private published =
    [ "RS256", "{\"kty\":\"RSA\",\"n\":\"ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ\",\"e\":\"AQAB\"}",
      "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
      "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"
      "ES256", "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\",\"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\"}",
      "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
      "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q" ]

let private ask (algorithm: string) (jwk: string) (signed: string) (signature: string) : Result<bool, string> =
    let mutable answer = Error "no answer"
    dotnet algorithm jwk signed signature (fun a -> answer <- a)
    answer

let private text (bytes: byte[]) = JStr(Base64.encodeUrl bytes)

/// A key of its own, its public half as a JWK, and how it signs.
let private signer (algorithm: string) : (string * Json) list * (byte[] -> byte[]) =
    if algorithm = "RS256" then
        let rsa = RSA.Create 2048
        let p = rsa.ExportParameters false
        [ "kty", JStr "RSA"; "n", text p.Modulus; "e", text p.Exponent ], fun data -> rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
    else
        let ec = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        let p = ec.ExportParameters false
        [ "kty", JStr "EC"; "crv", JStr "P-256"; "x", text p.Q.X; "y", text p.Q.Y ], fun data -> ec.SignData(data, HashAlgorithmName.SHA256)

let private signedToken (algorithm: string) =
    let jwk, sign = signer algorithm
    let now = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
    let input =
        Jwt.signingInput
            (JObj [ "alg", JStr algorithm; "kid", JStr "k1" ])
            (JObj [ "iss", JStr "https://accounts.google.com"; "aud", JStr "app"; "sub", JStr "u-1"; "exp", JNum(float (now + 300L)) ])
    let ports =
        { Send = fun _ _ _ _ k -> k (Ok(200, Json.stringify (JObj [ "keys", JArr [ JObj(("kid", JStr "k1") :: jwk) ] ])))
          Now = fun () -> now
          Random = fun n -> Array.zeroCreate n }
    ports, input + "." + Base64.encodeUrl (sign (Encoding.ASCII.GetBytes input))

let private verified (algorithm: string) (change: string -> string) =
    let ports, token = signedToken algorithm
    let provider = Providers.google |> Provider.rules (fun rules -> { rules with Algorithms = [ algorithm ] })
    let app = Client.create provider "app" Public "https://app.example/callback"
    let mutable answer = None
    IdToken.verify ports dotnet (SigningKeys()) app None (change token) (fun r -> answer <- Some r)
    match answer with
    | Some(Ok profile) -> profile.Subject
    | Some(Error(Invalid reason)) -> reason
    | _ -> "no answer"

/// The same token with another subject: the signature is no longer over what it says.
let private forged (token: string) =
    let parts = token.Split('.')
    let claims = Encoding.UTF8.GetString((Base64.decodeUrl parts.[1]).Value).Replace("u-1", "u-2")
    parts.[0] + "." + Base64.encodeUrl (Encoding.UTF8.GetBytes claims) + "." + parts.[2]

let tests =
    testList "signatures (.NET)" [
        testCase "the published examples hold, a changed one does not" <| fun () ->
            for algorithm, jwk, signed, signature in published do
                Expect.equal (ask algorithm jwk signed signature) (Ok true) algorithm
                Expect.equal (ask algorithm jwk (signed + "A") signature) (Ok false) (algorithm + " changed")
        testCase "a key that is none, an algorithm it does not know" <| fun () ->
            let isError (r: Result<bool, string>) = match r with Error _ -> true | Ok _ -> false
            Expect.equal (isError (ask "RS256" "{}" "a.b" "c2ln"), isError (ask "HS256" "{}" "a.b" "c2ln")) (true, true) "no answer"
        testCase "an ID token signed with a key of its own, RS256 and ES256; a forged one" <| fun () ->
            for algorithm in [ "RS256"; "ES256" ] do
                Expect.equal (verified algorithm id) "u-1" algorithm
                Expect.equal (verified algorithm forged) "ID token: the signature is not the provider's" (algorithm + " forged")
    ]
