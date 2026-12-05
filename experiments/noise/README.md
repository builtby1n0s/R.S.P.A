# Separate Noise transport experiment

This Go module contains an experimental authenticated channel for an existing, ordered, bidirectional byte stream. It has its own dependency lockfile. The Windows backup CLI and the Rust/SPARK build are independent of this module.

## Protocol and API

Both endpoints provision a static X25519 identity and a trusted copy of their peer's public key out of band. The application supplies the connection and a deadline. After both handshake messages succeed, `Handshake` returns a channel with separate send and receive cipher states. The selected suite is `Noise_KK_25519_ChaChaPoly_SHA256` with the prologue `rspa/transport/kk/v1`. [Noise handshake patterns](https://noiseprotocol.org/noise.html#interactive-handshake-patterns-fundamental)

Each frame starts with a two-byte unsigned big-endian length. The two handshake frames each carry 48 bytes with an empty application payload. A transport frame carries a 16-byte authentication tag and up to 65,519 plaintext bytes. Each direction requires ordered delivery. A framing, authentication or I/O error closes the connection. Closing the connection carries no authenticated indication that a file or application-level exchange is complete.

## Trust and review

Someone who obtains a static private key can impersonate that identity in future handshakes. Someone who obtains a live directional transport key can read or forge traffic for that direction within that session. Protection of past traffic depends on the handshake's ephemeral secrets remaining unavailable. Go's managed memory offers no demonstrated key-erasure guarantee here. An application must decide how pins are enrolled, rotated and revoked.

The local test cases use in-memory connections for mutual pinning, both directions, empty and maximum messages, a wrong peer pin and a repeated frame. The SPARK proof in the parent project covers Format 0x03 records. Independent protocol and implementation review remains outstanding for this experiment.
