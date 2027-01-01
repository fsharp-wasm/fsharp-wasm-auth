# Sign-in and the keys of data (2026-12-31)

This library says **who is asking** and what their requests may do. It holds no key of any data. Who can **decrypt** what is the matter of
[FSharp.Wasm.Crypto](https://github.com/fsharp-wasm/fsharp-wasm-crypto): a graph of keys, data sealed once, each sign-in opening only the keys it is meant to. Layers can be
skipped (a direct envelope) and several keys combined in any order. The design is written once, in
[docs/layers.md](https://github.com/fsharp-wasm/fsharp-wasm-crypto/blob/develop/docs/layers.md).

## Where the two meet

- Local accounts and roles are `FSharp.Wasm.Accounts` (fsharp-wasm-core), not this library. Its roles and grants can already be turned into a key policy
  (`Graph.ofAccounts` in fsharp-wasm-crypto). It still keeps its own keyring; **moving it onto the vault is not decided**.
- **A sign-in here gives no decryption secret.** `SignIn` and `IdToken` prove an identity `(Issuer, Subject)`; a token passes a `Gate`. Sealed data additionally needs a
  secret only that person has: a passkey (WebAuthn PRF) or device key where there is one, **by default otherwise a key the backend stores sealed under a passphrase**
  (decided 2026-12-31). A key the server holds itself is a deliberate exception per data area. None of this is built.
- A `Gate` refusing a request and a key that does not open are two separate guards. Deriving both from one policy is an idea, not a decision.

Nothing in this library depends on FSharp.Wasm.Crypto today.
