module FSharp.Wasm.Auth.Tests.Program

[<EntryPoint>]
let main _ =
    if Wasmecto.Runner.runAll (fun line -> printfn "%s" line) (SignInTests.suites @ AccessTests.suites @ [ VerifierTests.tests ]) = 0 then 0 else 1
