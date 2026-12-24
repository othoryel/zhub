# Windows development launcher

Run `windows\build-rust.ps1` from PowerShell to build the UI, test the Rust workspace and copy the GUI, daemon and proxy helper actually reported by Cargo into `dist\`. The output can come from the default target directory, `CARGO_TARGET_DIR` or Cargo's project configuration.

`run-windows.bat` starts the GUI. `run-windows.bat --service` runs the daemon in the foreground and returns its exit code. Both choose one build directory:

1. A complete `dist\` from the developer build script (all three executables).
2. A complete `target\release\`, if `dist\` is missing or incomplete.
3. For an intentionally partial build, the requested executable alone, first in `target\release\`, then in `dist\`.

If you just ran Cargo directly and want that exact binary even though an older complete `dist\` exists, launch the executable Cargo built (for example `target\release\zhub.exe`) or rerun the developer build script. The launcher does not guess which build is newer from timestamps.

For the separately verified, four-executable end-user Portable package and Setup, see [packaging/windows](../packaging/windows/README.md).
