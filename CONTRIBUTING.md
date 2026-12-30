# Contributing

1. Install `rustup`; the pinned toolchain installs itself.
2. Before sending a change, run:

   ```sh
   cargo fmt --all
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo test --workspace --all-features
   sh tools/cross-test.sh     # needs qemu-user-static
   sh tools/system-test.sh    # needs Docker
   ```

3. Rules for code in this repository:
   - No `unsafe` outside `crates/sys`. New unsafe code needs a `SAFETY:`
     comment and a review.
   - Persistent writes go through `ruddi_common::fsutil`.
   - Persisted formats stay forward-tolerant (additive changes only), so an
     A/B rollback can read what a newer release wrote.
   - All code here is original. Never copy code from other projects with
     different licences.
4. By contributing you agree that your contribution is licensed under
   AGPL-3.0-or-later.
