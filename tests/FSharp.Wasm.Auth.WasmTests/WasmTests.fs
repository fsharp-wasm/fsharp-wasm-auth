/// The WasmGC run of the suites: a compiled module exports the functions of its last file.
module FSharp.Wasm.Auth.WasmTestsMain

open Wasmecto.Runner

do register (FSharp.Wasm.Auth.Tests.SignInTests.suites @ FSharp.Wasm.Auth.Tests.AccessTests.suites)

let wasmecto_run () : int = runRegistered ()
