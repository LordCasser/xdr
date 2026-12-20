//! Deterministic step-budget metering for native and `wasm32` targets.
//!
//! Avoids wall-clock syscalls on hot paths while guaranteeing bounded linear-time
//! termination across all lexers, binary scanners, and DFA matchers.

use core::fmt;

/// Default deterministic evaluation budget per request or sink call.
pub const DEFAULT_FUEL_BUDGET: u32 = 50_000;
/// Lower bound for policy-configured fuel budgets.
pub const MIN_FUEL_BUDGET: u32 = 1_000;
/// Upper bound for policy-configured fuel budgets.
pub const MAX_FUEL_BUDGET: u32 = 2_000_000;

/// Returned when an evaluation exhausts its configured [`Fuel`] budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetExceeded;

impl fmt::Display for BudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("deterministic evaluation fuel budget exceeded")
    }
}

impl std::error::Error for BudgetExceeded {}

/// Clamp a policy-supplied fuel budget into `[MIN_FUEL_BUDGET, MAX_FUEL_BUDGET]`.
#[inline]
pub const fn clamp_fuel_budget(budget: u32) -> u32 {
    if budget < MIN_FUEL_BUDGET {
        MIN_FUEL_BUDGET
    } else if budget > MAX_FUEL_BUDGET {
        MAX_FUEL_BUDGET
    } else {
        budget
    }
}

/// Deterministic step counter enforcing bounded work per evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fuel {
    remaining: u32,
    initial: u32,
}

impl Fuel {
    /// Creates a new fuel meter with the given step budget.
    #[inline]
    pub const fn new(budget: u32) -> Self {
        Self {
            remaining: budget,
            initial: budget,
        }
    }

    /// Consumes `steps` units of fuel, failing immediately if remaining fuel is insufficient.
    #[inline]
    pub fn consume(&mut self, steps: u32) -> Result<(), BudgetExceeded> {
        if steps > self.remaining {
            self.remaining = 0;
            return Err(BudgetExceeded);
        }
        self.remaining -= steps;
        Ok(())
    }

    /// Consumes `steps` from a `usize` count, failing on overflow or budget exhaustion.
    #[inline]
    pub fn consume_usize(&mut self, steps: usize) -> Result<(), BudgetExceeded> {
        let steps_u32 = u32::try_from(steps).map_err(|_| {
            self.remaining = 0;
            BudgetExceeded
        })?;
        self.consume(steps_u32)
    }

    /// Total fuel units consumed so far.
    #[inline]
    pub const fn consumed(&self) -> u32 {
        self.initial.saturating_sub(self.remaining)
    }

    /// Remaining fuel units available.
    #[inline]
    pub const fn remaining(&self) -> u32 {
        self.remaining
    }

    /// Initial budget configured for this meter.
    #[inline]
    pub const fn initial(&self) -> u32 {
        self.initial
    }
}
