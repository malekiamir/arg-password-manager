# Spec vectors

Test cases for the Arg protocol specification, in the format of `00-overview.md` section 11. Each spec file lists what it needs in its section "Test vectors".

- `cargo run -p xtask -- vectors` writes them from the code. `cargo test -p arg-core vectors` checks that the code still produces them byte for byte. Do not edit them by hand.
- `scripts/ci/extension-wasm.sh` runs the cases of `08-extension/` that concern the extension on its WebAssembly module.
- They use fixed keys that anyone can read here. Nothing real is protected by them.
- One `reject` case has one expected code: the first check that fails, in the order the spec gives.

What exists on 2027-01-01 (spec v0.13), and what does not:

| Spec file | Here | Not yet |
|---|---|---|
| 01 section 6.3 | Items 1 to 9 | Item 7's designee wraps and item 9's designee cases: M4 |
| 02 section 6.2 | Items 1 to 8 | |
| 03 section 6.3 | Items 1 to 3 and 14; item 10 but for what a piece of evidence proves; item 13 for device lists, key possession, fingerprints and fork evidence | Items 4 to 9, 11, 12 and 15, and the rest of items 10 and 13: rosters, checkpoints and invites, M4 |
| 04 section 6.3 | | All: sharing, M4 |
| 05 section 6.3 | Items 1 to 4, 8 and 9; items 5, 7 and 10 for the owner's own vault | Item 6 and all cases with grants, organizations or fill-only items: M4. Item 7's cases with a deletion ask the user, so they are tests of `arg-core` instead |
| 06 section 6.3 | Items 1 to 6; item 7 for the kit; item 9: sign-up, enrollment, revocation, kit recovery, account deletion | Item 7's designee and handover cases, item 8, and item 9's admin approval and designee recovery: M4 or later |
| 07 section 6.2 | | All. Items 2 to 4 and 6 wait for attestation (M6). Items 1 and 5 have code but no file yet: tests of `arg-crypto` and `arg-platform` cover the key agreement, and 02's files cover the local-unlock record |
| 08 section 6.3 | Items 1 to 6 | |
