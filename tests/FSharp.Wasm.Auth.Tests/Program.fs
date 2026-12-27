module FSharp.Wasm.Auth.Tests.Program

[<EntryPoint>]
let main _ =
    if Wasmecto.Runner.runAll (fun line -> printfn "%s" line) AuthTests.suites = 0 then 0 else 1
