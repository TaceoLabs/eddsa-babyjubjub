[private]
default:
    @just --justfile {{ justfile() }} --list --list-heading $'Project commands:\n'

lint:
    cargo fmt --all -- --check
    # We do these standalone checks to not have wrong passes due to workspace dependencies
    # So we cd into the subcrate and run the checks as if it was standalone
    just lint-subcrate poseidon2
    just lint-subcrate eddsa
    just lint-subcrate threshold-eddsa
    # ark-babyjubjub intentionally does not opt into the workspace lints
    just lint-subcrate ark-babyjubjub

lint-subcrate SUBCRATE:
    cd {{ SUBCRATE }} && cargo all-features clippy --all-targets -q -- -D warnings
    cd {{ SUBCRATE }} && RUSTDOCFLAGS='-D warnings' cargo doc --all-features -q --no-deps

test:
    cargo test --workspace --all-features --all-targets

# Check and test each curve feature alone and with no curve at all
test-features:
    cargo clippy -p taceo-eddsa --no-default-features --all-targets -- -D warnings
    cargo test -p taceo-eddsa --no-default-features
    cargo clippy -p taceo-eddsa --no-default-features --features babyjubjub --all-targets -- -D warnings
    cargo test -p taceo-eddsa --no-default-features --features babyjubjub
    cargo clippy -p taceo-eddsa --no-default-features --features jubjub --all-targets -- -D warnings
    cargo test -p taceo-eddsa --no-default-features --features jubjub
    cargo clippy -p taceo-threshold-eddsa --no-default-features --all-targets -- -D warnings
    cargo test -p taceo-threshold-eddsa --no-default-features
    cargo clippy -p taceo-threshold-eddsa --no-default-features --features babyjubjub --all-targets -- -D warnings
    cargo test -p taceo-threshold-eddsa --no-default-features --features babyjubjub
    cargo clippy -p taceo-threshold-eddsa --no-default-features --features jubjub --all-targets -- -D warnings
    cargo test -p taceo-threshold-eddsa --no-default-features --features jubjub

check-pr: lint test test-features
