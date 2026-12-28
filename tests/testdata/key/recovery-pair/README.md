# ritueel's vectors of a recovery pair in software

TEST DATA ONLY: these files hold private keys that anybody can read. Never use them for a real pair.

They are copies of public test material of ritueel, whole and unchanged. ritueel is under the MIT licence of the same
holder as this repository (see `LICENSE`):

| here | in ritueel | commit | SHA-256 |
|---|---|---|---|
| `content.json` | `testdata/recovery-software/v1/content.json` | `02a1b62d1c52b48d591d32e34a9000e463b9095e` | `6fc7b494932bc1e1cee7641a92bff171140c5c33142e348a25f6c2ee9628bb1c` |
| `content-leading-zero.json` | `testdata/recovery-software-leading-zero/v1/content.json` | `c7c7b75312c88fc8d559750fa157db100f64228e` | `a8d941af541cefc9c74cac21f58273f25a7b6b5c85345004db4b3beb6b026a7a` |
| `pair.age.b64` | `testdata/recovery-software/v1/pair.age.b64` | `816a3870343ac565880c6b24591f56ba2de2f9dc` | `8502afff8b6d283dd381129e896897ee56450407c98820bb10a3f2c5f16730c8` |
| `pair-leading-zero.age.b64` | `testdata/recovery-software-leading-zero/v1/pair.age.b64` | `816a3870343ac565880c6b24591f56ba2de2f9dc` | `1860bbb952a141e0f2c816ac78336b917605e94f34d8e2611a4e9ec5755fe9f9` |
| `manifest.json` | `testdata/recovery-software/v1/manifest.json`, the same in both sets | `816a3870343ac565880c6b24591f56ba2de2f9dc` | `e70536e16c6000dad694ba7a11afd2d2522e78c791b5f95ebc18b77cbc2c7dea` |

The two `content` files are the content of a recovery file: canonical JSON with no line end, the form that
`store restore` reads as an unlocked pair file. The P-384 private key of the second begins with a zero octet, which a
writer that trims numbers would lose.

The two `.age.b64` files are the locked files of these contents, in base64. Their test passphrase is in `manifest.json`.
ritueel's sets also hold a public record and a message for each pair. They are not copied, because nothing here reads them.
