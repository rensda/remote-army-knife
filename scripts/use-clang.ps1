# Dot-source: . scripts/use-clang.ps1
# Use-Clang: makes clang available for this process (the ring crate needs it for ARM64 Windows).
# Does nothing if clang is already on PATH; otherwise looks up the Visual Studio component
# "C++ Clang Compiler for Windows" with vswhere and prepends its bin folder to $env:Path.
function Use-Clang {
    if (Get-Command clang -ErrorAction SilentlyContinue) { return }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $inst = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Llvm.Clang -property installationPath
        if ($inst) {
            $sub = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "ARM64" } else { "x64" }
            $bin = Join-Path (@($inst)[0]) "VC\Tools\Llvm\$sub\bin"
            if (Test-Path (Join-Path $bin "clang.exe")) {
                $env:Path = "$bin;$env:Path"
                return
            }
        }
    }
    throw 'clang not found: install the VS component "C++ Clang Compiler for Windows"'
}
