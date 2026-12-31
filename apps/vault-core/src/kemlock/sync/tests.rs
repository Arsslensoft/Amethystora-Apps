//! Runs against a Kemlock Server of our own (`fake.rs`): discovery, DPoP end to end, tokens, sign-in, every kind of item both ways
//! with the examples of `spec-items.md` section 4, the run (revisions, conflicts, tombstones, the signed manifest, files, the guard),
//! every attack a client can refuse, and two clients on one account. A vault here is a map, applied
//! the way the service applies a run's groups (`tests/common.rs`).

mod attacks;
mod combined;
mod common;
mod discovery;
mod dpop_tokens;
mod engine_runs;
mod items_both_ways;
mod second_steps;
mod signing_in;
mod the_fake;
mod tokens;
