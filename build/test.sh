#!/usr/bin/env bash
# test.sh [both|dotnet|wasm] — the Wasmecto suites under .NET, and compiled to WebAssembly GC and run in Node.
#   wasm needs `wasm-tools` and FSHARP_WASM_DIR, a checkout of fsharp-wasm (of the tool's release tag) for its runner tests/Wasm/run.mjs.
#   The compiler is the tool of .config/dotnet-tools.json; FW_WASM names another (tools/fw/latest.sh of fsharp-wasm-core sets it for a checkout).
set -euo pipefail
cd "$(dirname "$0")/.."
MODE="${1:-both}"
if [[ $MODE != wasm ]]; then
  echo "==> .NET"
  dotnet run --project tests/FSharp.Wasm.Auth.Tests -c Release
fi
if [[ $MODE != dotnet ]]; then
  echo "==> WebAssembly GC"
  : "${FSHARP_WASM_DIR:?a checkout of fsharp-wasm, for tests/Wasm/run.mjs}"
  [[ -n "${FW_WASM:-}" ]] || dotnet tool restore > /dev/null
  # the compiler wants the reference assemblies of the project references on disk
  dotnet build tests/FSharp.Wasm.Auth.WasmTests -c Release --nologo -v q > /dev/null
  ${FW_WASM:-dotnet fsharp-wasm} tests/FSharp.Wasm.Auth.WasmTests --outDir dist/tests --noCache
  wasm-tools validate dist/tests/WasmTests.wasm --features all
  node "$FSHARP_WASM_DIR/tests/Wasm/run.mjs" dist/tests/WasmTests.wasm
fi
