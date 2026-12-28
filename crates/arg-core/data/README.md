# Data files

`eff_large_wordlist.txt`: the EFF long word list for passphrases (7,776 words), from
https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt (fetched 2026-12-10; SHA-256 of the
original file `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e`), with the dice
numbers removed. By the Electronic Frontier Foundation, licensed under Creative Commons
Attribution 3.0 United States (CC BY 3.0 US). The desktop app credits it in its About box.

`public_suffix_list.dat`: the Public Suffix List, for the registrable domain of a host (spec 08
section 3.6.3). Unchanged from commit `46320cb23b6d1c992705ca025e47ff1ec3e2e3a5` of
https://github.com/publicsuffix/list (2026-12-08; 350,780 bytes; SHA-256
`4d0a367574d89792bf8f3ec4b6b7cc5676fb8f4af21e796bb391a00bcbcdc503`). Under the Mozilla Public
License 2.0, whose text is at https://mozilla.org/MPL/2.0/. The About box says where to get it.

`public_suffix_tests.txt`: the list's own test cases, `tests/tests.txt` of the same commit (SHA-256
`61a3a502cf471d1a919d5e43c10e910023b0c4230e1db506f8e2ff0b47d2234e`), in the public domain (CC0).
Only a unit test reads it.

`look_alikes.txt`: letters and digits of other alphabets that look like a Latin one, for the hint of
spec 08 section 3.6.4. 452 characters for 33 letters and digits: each line is the Latin character,
then the code points that resemble it. Made by `scripts/look_alikes.py` from Unicode's
`confusables.txt` 18.0.0 of 2026-08-06
(https://www.unicode.org/Public/security/latest/confusables.txt, fetched 2026-12-25; SHA-256
`6ed3ee967c9dfdf6677d563c9985182fbc50a2efb7d6059cd57b2e2ce18f5b92`); the table's own SHA-256 is
`cfa2a10478fecadba926f71e8da6012672ea344c273c02599c4059d5988d272d`. Under the Unicode License V3,
in `LICENSE-UNICODE.txt`.

## Updating the Public Suffix List

The list changes only with a release of Arg, never by a download at run time (spec 08 section 3.6.3).
With each release, take a commit that is at least 14 days old, replace both files of the list from
that same commit, and enter its id, date and hashes above. `cargo test -p arg-core address::` then
runs the list's own cases, and `cargo run -p xtask -- vectors` must leave `addresses.json` as it was.
