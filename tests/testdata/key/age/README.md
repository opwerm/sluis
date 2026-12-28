# Public test files of the age format

TEST DATA ONLY: the passphrases and the file keys stand in the files.

Here are 46 of the test files of the [age format](https://age-encryption.org/v1). They are from
<https://github.com/C2SP/CCTV>, folder `age/testdata`, commit `4448f2097b2daa812c91a26141f9f36c2096b9ca`. Its
[README](https://github.com/C2SP/CCTV/blob/4448f2097b2daa812c91a26141f9f36c2096b9ca/age/README.md) says how a file is read.
`kits/rust/sluis-recovery/src/tests.rs` uses them and says of each what the reader answers.

- `testdata/` has 26 of them, whole and unchanged.
- `other-recipients.json` has the other 20. Their recipient is an X25519 key, and each test file has the private key in it. No
  private key of that form may stand in this repository, and the tests do not need it. So the JSON file has only the name, what
  is expected, the file key, and the age file itself in base64.

They are test files for any reader of the format. sluis reads one form of it only, the
[recovery file that ritueel makes](https://github.com/opwerm/ritueel/blob/main/docs/reference/recovery-software.md). So these
are here:

- every file about a passphrase (`scrypt*`), about the MAC of the header (`hmac*`) and about the lines of the header;
- the files about the content that are small enough for a recovery file (`stream_*`);
- one armoured file.

These are not here:

- the other `stream_*` files: they have a content of more than one chunk of 64 KiB, or of one full chunk, and a recovery file
  has at most 4 KiB;
- `x25519*`, `hybrid*` and `stanza_*`: other recipients, which are refused whatever stands in them;
- the other `armor_*` files: an armoured file is refused by its first line.

## Licence

The authors offer the files under the Zero-Clause BSD licence, CC0 1.0 or the Unlicense. sluis takes the first:

Copyright (c) 2022 The age Authors

Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted.

**The software is provided "as is" and the author disclaims all warranties with regard to this software including all implied
warranties of merchantability and fitness. In no event shall the author be liable for any special, direct, indirect, or
consequential damages or any damages whatsoever resulting from loss of use, data or profits, whether in an action of contract,
negligence or other tortious action, arising out of or in connection with the use or performance of this software.**
