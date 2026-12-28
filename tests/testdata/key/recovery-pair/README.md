# ritueel's vectors of a recovery pair in software

TEST DATA ONLY: these files hold private keys that anybody can read. Never use them for a real pair.

They are copies of public test material of ritueel, whole and unchanged. ritueel is under the MIT licence of the same
holder as this repository (see `LICENSE`):

| here | in ritueel | commit | SHA-256 |
|---|---|---|---|
| `content.json` | `testdata/recovery-software/v1/content.json` | `02a1b62d1c52b48d591d32e34a9000e463b9095e` | `6fc7b494932bc1e1cee7641a92bff171140c5c33142e348a25f6c2ee9628bb1c` |
| `content-leading-zero.json` | `testdata/recovery-software-leading-zero/v1/content.json` | `c7c7b75312c88fc8d559750fa157db100f64228e` | `a8d941af541cefc9c74cac21f58273f25a7b6b5c85345004db4b3beb6b026a7a` |

Each is the content of a recovery file: canonical JSON with no line end, the form that `store restore` reads as an
unlocked pair file. The P-384 private key of the second begins with a zero octet, which a writer that trims numbers
would lose. ritueel's sets also hold the locked file of each content. They are not copied, because reading a locked pair
is planned and not built.
