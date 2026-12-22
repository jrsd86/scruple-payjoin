# Source provenance

Core uses https://github.com/scruple-money/scruple at 5ca9e3ec646c5348f87ffaa0cc3ca38c642d43a0 (master snapshot reporting 0.1.1). The archive header identified the revision. Its two Git dependencies for scruple-cash-core and scruple-cash-wallet were redirected in core/Cargo.toml to the same upstream revision in mint/. The core Rust sources are unchanged. See core/LICENSE.

Mint uses https://github.com/scruple-money/scruple-mint at 43ee6b8173647fd3764d93faeef9b3bf1dd2c40e. See mint/LICENSE. No signed tag verification was performed.

The 0.2.3 source distribution was tested on Linux x86_64 using Rust 1.94.0, CMake 3.31.6 and a local directory source for locked dependencies. No macOS binary is included. Tests of older versions do not establish compatibility of this version with other upstream revisions.
