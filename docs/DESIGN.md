# Design

The full architecture write-up will be completed after Slices 1–6 pass QA.

## Current checker platform limitations

The checker uses native, handle-relative file access to avoid following a symbolic link when a target entry changes during a scan. The implementation is enabled for macOS and Linux on x64 and arm64. Windows and other architectures currently fail closed before scanning.

The macOS implementation has been exercised on the development machine, including a concurrent symbolic-link replacement test. The Linux implementation and the other supported architecture have not yet been verified in this workspace. Validate both Linux architectures and the remaining macOS architecture on their respective platforms before relying on them for security-sensitive scans. Add and test a handle-based Windows implementation before supporting Windows directly. Docker availability and Linux behavior will be verified during the CI and Docker slice.
