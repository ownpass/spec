# OwnPass specification

The contract between every part of OwnPass: the cryptography, the API, and the test vectors that prove two
implementations agree. OwnPass is a self-hosted, zero-knowledge password manager: the server stores only ciphertext, and
all keys stay on the devices.

| File | What it is |
|---|---|
| [`crypto-spec.md`](crypto-spec.md) | The cryptography specification, version 1: key hierarchy, key derivation, the encrypted string format, records, sharing, key rotation, recovery and the threat model. Normative: every client must implement it identically. |
| [`openapi.yaml`](openapi.yaml) | The API of an OwnPass server (OpenAPI 3.1). Every field called a key, an EncString or a KDF configuration is defined in the cryptography specification. |
| [`test-vectors/crypto-v1.json`](test-vectors/crypto-v1.json) | A complete worked example of the specification, with fixed inputs and the expected output of every step. |
| [`test-vectors/generate.mjs`](test-vectors/generate.mjs) | Produces `crypto-v1.json` from fixed inputs, so the file is reproducible. |
| [`test-vectors/verify.mjs`](test-vectors/verify.mjs) | Checks `crypto-v1.json` with WebCrypto, the API that browsers and the extension use, and tests the cases an implementation must refuse. |

## Who uses it

- The [server](https://github.com/ownpass/api-server) implements the API, and has a test that loads the vectors.
- The web app, the browser extension and the Android app implement the cryptography. The web and Android apps have a
  test that loads `crypto-v1.json` and compares their own results with it.

A change to the cryptography or the API starts here, and ships with updated vectors.

## Working with the vectors

You need Node.js 24.7 or newer, which has Argon2 in `node:crypto`.

    node test-vectors/generate.mjs > test-vectors/crypto-v1.json    # regenerate
    node test-vectors/verify.mjs                                     # verify with WebCrypto

`crypto-v1.json` is generated: do not edit it by hand. After a change to `generate.mjs`, regenerate it and commit both.

To use the vectors in another implementation, load the JSON, run each step with the `input` values, and compare with
`output`. The `description` and the section numbers in `crypto-spec.md` say which step is which.

## Reading the specification

Start with sections 1 to 4 (goals, notation, primitives and the key hierarchy), then read 5 (the account) and 6
(encrypted strings). Records and sharing are section 7, and the threat model, with what the server can and cannot do, is
section 12.

## Found a problem?

A mistake or an ambiguity in the specification is worth an issue: two implementations that read it differently are a
bug in the specification. For a weakness in the design, do not open a public issue: use the
[private report](https://github.com/ownpass/.github/security/advisories/new).

## Licence

Not decided yet, so for now all rights are reserved. The specification is public so that it can be read and reviewed.
