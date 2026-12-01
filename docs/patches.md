# Patches

**The changes lynx makes, in the open, to crates it takes from crates.io.**

---

## 💡 About

🩹 A crate that stops lynx from meeting its constitution is patched in the repository (constitution, Principle XI). `patches/<name>-<version>/` holds the release's SHA-256, as crates.io's index records it, and the patches, applied in the order of their names; `scripts/patched.sh` downloads each release, refuses a checksum that differs, unpacks it into `.build/patched/` and applies the patches, refusing one that does not apply. The workspace's `[patch.crates-io]` points at those folders, so the script runs before any cargo command — `tests/native.sh` runs it in its networked step. Each patch is an Accepted Deviation of the specification that needs it, dropped once the crate carries an equivalent change.

| Patch | What it does | Why |
|---|---|---|
| `iroh-1.5.0/0001-quic-initial-suite`, `iroh-relay-1.5.0/0001-quic-initial-suite` | QUIC's Initial packets take AES-128-GCM from ring's provider when lynx's offers only ChaCha20-Poly1305 | the release takes the Initial cipher only from the negotiable suites; lynx negotiates ChaCha20-Poly1305 alone (spec 004, FR-002, AD-05) |
| `iroh-1.5.0/0002-session-resumption` | `Builder::session_resumption(false)`: no ticket kept or issued, no early data sent or accepted | the release always issues tickets and accepts early data when it accepts a connection; lynx resumes nothing (FR-006, AD-05) |

✅ lynx's own tests show both on every run: a connection whose provider offers ChaCha20-Poly1305 alone, and no second connection able to start with early data.
