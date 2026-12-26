//! Property-test budgets, shared by the unit tests and `tests/prop_channel.rs`.

use std::env;

use proptest::test_runner::{Config, FileFailurePersistence};

/// How expensive one case of a property test is.
#[derive(Debug, Clone, Copy)]
pub(crate) enum PropTier {
    /// Pure codec, parser, or state-machine step.
    Unit,
    /// Multi-step simulation.
    Sim,
}

/// `SIGLA_PROPTEST_PROFILE=deep` runs many more cases; `PROPTEST_CASES` sets the count directly.
pub(crate) fn config(tier: PropTier, regressions: &'static str) -> Config {
    let deep = env::var("SIGLA_PROPTEST_PROFILE").is_ok_and(|profile| profile == "deep");
    let cases = match (deep, tier) {
        (false, PropTier::Unit) => 64,
        (false, PropTier::Sim) => 32,
        (true, PropTier::Unit) => 1_024,
        (true, PropTier::Sim) => 256,
    };
    let explicit = env::var("PROPTEST_CASES")
        .ok()
        .and_then(|raw| raw.parse().ok());
    Config {
        cases: explicit.unwrap_or(cases),
        max_shrink_iters: if deep { 4_096 } else { 1_024 },
        max_shrink_time: if deep { 30_000 } else { 10_000 },
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(regressions))),
        ..Config::default()
    }
}

/// The `ProptestConfig` for a [`PropTier`]. Failing seeds go to
/// `proptest-regressions/<test target>.txt`.
macro_rules! proptest_config {
    ($tier:expr) => {
        $crate::test_support::config(
            $tier,
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/proptest-regressions/",
                env!("CARGO_CRATE_NAME"),
                ".txt"
            ),
        )
    };
}
pub(crate) use proptest_config;
