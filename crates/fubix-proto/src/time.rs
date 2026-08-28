//! Protocol time: absolute lifetime bounds, coarse buckets, and saturating arithmetic.
//!
//! §17 fixes the maximum lifetime of a Drop at exactly 15,552,000 seconds and
//! requires that the bound be *immutable from creation* (`R-LIFE-01`). The
//! specification explicitly chooses a fixed second count over a calendar `P6M`
//! interpretation so that every implementation, on every platform, computes the
//! same boundary from the same creation instant (§6.2.2, §24.1).
//!
//! Time arithmetic here never wraps and never panics. A wrapped expiry
//! computation is not a rounding error; it is an unbounded lifetime.

use core::fmt;

use crate::codec::{self, Decode, Encode, Reader, Writer};

/// Seconds in the protocol's maximum Drop lifetime: 180 fixed days.
pub const MAX_LIFETIME_SECS: u64 = 180 * 24 * 3600;

/// The maximum lifetime as a [`Duration`].
pub const MAX_LIFETIME: Duration = Duration::from_secs(MAX_LIFETIME_SECS);

/// Granularity to which server-visible creation and update times are rounded.
///
/// §6.2.23 and report §6.3: commit-time clustering deanonymizes timezone and
/// sleep schedule with high reliability, so no server-visible timestamp is
/// recorded at finer resolution than one hour. This bounds, but does not remove,
/// the activity fingerprint — the running service still observes the request.
pub const COARSE_BUCKET_SECS: u64 = 3600;

/// Tolerance applied when comparing a client-supplied expiry against server time.
pub const CLOCK_SKEW_TOLERANCE_SECS: u64 = 300;

/// A point in time, in whole seconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Timestamp(u64);

impl Timestamp {
    /// The Unix epoch.
    pub const EPOCH: Self = Self(0);
    /// The largest representable timestamp.
    pub const MAX: Self = Self(u64::MAX);

    /// Constructs a timestamp from whole seconds since the Unix epoch.
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs)
    }

    /// Returns whole seconds since the Unix epoch.
    pub const fn as_secs(self) -> u64 {
        self.0
    }

    /// Adds a duration, saturating at [`Timestamp::MAX`].
    #[must_use]
    pub const fn saturating_add(self, duration: Duration) -> Self {
        Self(self.0.saturating_add(duration.0))
    }

    /// Adds a duration, returning `None` on overflow.
    pub const fn checked_add(self, duration: Duration) -> Option<Self> {
        match self.0.checked_add(duration.0) {
            Some(secs) => Some(Self(secs)),
            None => None,
        }
    }

    /// Returns the duration from `earlier` to `self`, or zero if `self` is earlier.
    pub const fn saturating_since(self, earlier: Self) -> Duration {
        Duration(self.0.saturating_sub(earlier.0))
    }

    /// Rounds down to the start of the enclosing [`COARSE_BUCKET_SECS`] bucket.
    ///
    /// Truncation, not rounding to nearest: a bucket boundary must never reveal
    /// that the true time was just past it.
    #[must_use]
    pub const fn coarse(self) -> Self {
        Self(self.0 - self.0 % COARSE_BUCKET_SECS)
    }

    /// Rounds down to an arbitrary bucket size. A zero or one-second bucket is
    /// the identity.
    #[must_use]
    pub const fn bucketed(self, bucket_secs: u64) -> Self {
        if bucket_secs <= 1 {
            self
        } else {
            Self(self.0 - self.0 % bucket_secs)
        }
    }

    /// Whether `self` is at or after `other`.
    pub const fn is_at_or_after(self, other: Self) -> bool {
        self.0 >= other.0
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}s", self.0)
    }
}

impl Encode for Timestamp {
    fn encode(&self, writer: &mut Writer) {
        writer.uint(self.0);
    }
}

impl Decode for Timestamp {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        reader.uint().map(Self)
    }
}

/// A span of time, in whole seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Duration(u64);

impl Duration {
    /// Zero duration.
    pub const ZERO: Self = Self(0);

    /// Constructs a duration from whole seconds.
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs)
    }

    /// Constructs a duration from whole days.
    pub const fn from_days(days: u64) -> Self {
        Self(days.saturating_mul(24 * 3600))
    }

    /// Returns whole seconds.
    pub const fn as_secs(self) -> u64 {
        self.0
    }

    /// Adds two durations, saturating at the representable maximum.
    #[must_use]
    pub const fn saturating_add(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }

    /// Whether this duration exceeds the protocol maximum lifetime.
    pub const fn exceeds_max_lifetime(self) -> bool {
        self.0 > MAX_LIFETIME_SECS
    }
}

impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = self.0 / 86_400;
        let hours = (self.0 % 86_400) / 3600;
        let minutes = (self.0 % 3600) / 60;
        match (days, hours, minutes) {
            (0, 0, 0) => write!(f, "{}s", self.0),
            (0, 0, m) => write!(f, "{m}m"),
            (0, h, m) => write!(f, "{h}h{m:02}m"),
            (d, h, _) => write!(f, "{d}d{h:02}h"),
        }
    }
}

impl Encode for Duration {
    fn encode(&self, writer: &mut Writer) {
        writer.uint(self.0);
    }
}

impl Decode for Duration {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        reader.uint().map(Self)
    }
}

/// The immutable lifetime boundary established when an object is created.
///
/// This type exists so that the absolute maximum can only ever be *computed at
/// creation* and thereafter *compared against*. There is no method that moves it
/// forward, which is the whole content of `R-LIFE-01`: the failure mode in the
/// reviewed prototype was a maximum recomputed as `now + 180 days` on every
/// write, yielding an effective lifetime of up to 359 days.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lifetime {
    created_at: Timestamp,
    absolute_max_expiry: Timestamp,
}

impl Lifetime {
    /// Establishes the lifetime boundary for an object created at `created_at`.
    ///
    /// The creation time is stored coarsened, and the boundary is derived from
    /// the coarsened value, so the boundary itself leaks no finer timing than the
    /// creation bucket already does.
    pub fn new(created_at: Timestamp) -> Self {
        Self::with_maximum(created_at, MAX_LIFETIME)
    }

    /// Establishes a boundary for protocol infrastructure with an explicitly
    /// specified maximum retention period.
    ///
    /// Drop objects use [`Lifetime::new`]. Catalog slots use this constructor so
    /// their descriptor can outlive the newest Drop in an epoch by one complete
    /// catalog epoch; the store selects that policy from the authenticated object
    /// kind, never from a client-supplied duration.
    pub fn with_maximum(created_at: Timestamp, maximum: Duration) -> Self {
        let created_at = created_at.coarse();
        Self {
            created_at,
            absolute_max_expiry: created_at.saturating_add(maximum),
        }
    }

    /// Reconstructs a lifetime from stored fields, validating the invariant.
    ///
    /// Used on the storage read path so that a corrupted or tampered record
    /// cannot present a boundary beyond what its creation time permits.
    pub fn restore(created_at: Timestamp, absolute_max_expiry: Timestamp) -> Option<Self> {
        Self::restore_with_maximum(created_at, absolute_max_expiry, MAX_LIFETIME)
    }

    /// Reconstructs a boundary created by [`Lifetime::with_maximum`].
    pub fn restore_with_maximum(
        created_at: Timestamp,
        absolute_max_expiry: Timestamp,
        maximum: Duration,
    ) -> Option<Self> {
        let expected = created_at.coarse().saturating_add(maximum);
        (absolute_max_expiry == expected).then_some(Self {
            created_at: created_at.coarse(),
            absolute_max_expiry,
        })
    }

    /// The coarsened creation time.
    pub const fn created_at(self) -> Timestamp {
        self.created_at
    }

    /// The immutable maximum expiry.
    pub const fn absolute_max_expiry(self) -> Timestamp {
        self.absolute_max_expiry
    }

    /// Clamps a requested expiry to the immutable boundary.
    ///
    /// Returns `None` when the request is already in the past, which callers
    /// treat as a rejected mutation rather than as an immediate expiry.
    pub fn clamp(self, requested: Timestamp, now: Timestamp) -> Option<Timestamp> {
        if requested <= now {
            return None;
        }
        Some(requested.min(self.absolute_max_expiry))
    }

    /// Whether a requested expiry is within the immutable boundary.
    pub const fn permits(self, requested: Timestamp) -> bool {
        requested.0 <= self.absolute_max_expiry.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_lifetime_matches_the_specified_second_count() {
        assert_eq!(MAX_LIFETIME_SECS, 15_552_000);
    }

    #[test]
    fn coarsening_truncates_and_is_idempotent() {
        let t = Timestamp::from_secs(3600 * 5 + 1799);
        assert_eq!(t.coarse().as_secs(), 3600 * 5);
        assert_eq!(t.coarse().coarse(), t.coarse());
        assert_eq!(Timestamp::from_secs(3599).coarse(), Timestamp::EPOCH);
    }

    #[test]
    fn arbitrary_buckets_truncate() {
        let t = Timestamp::from_secs(1_000_000);
        assert_eq!(t.bucketed(0), t);
        assert_eq!(t.bucketed(1), t);
        assert_eq!(t.bucketed(86_400).as_secs(), 11 * 86_400);
    }

    /// Falsification probe `A-14`: editing at day 179 must not extend the boundary.
    #[test]
    fn repeated_edits_never_extend_the_absolute_maximum() {
        let created = Timestamp::from_secs(1_000_000_000).coarse();
        let lifetime = Lifetime::new(created);
        let boundary = lifetime.absolute_max_expiry();
        assert_eq!(boundary, created.saturating_add(MAX_LIFETIME));

        let mut now = created;
        for _ in 0..400 {
            now = now.saturating_add(Duration::from_days(1));
            let requested = now.saturating_add(MAX_LIFETIME);
            let granted = lifetime.clamp(requested, now);
            match granted {
                Some(expiry) => assert!(expiry <= boundary, "expiry escaped the boundary"),
                None => break,
            }
            // The boundary is a value, not a field that a mutation path can move.
            assert_eq!(lifetime.absolute_max_expiry(), boundary);
        }
    }

    #[test]
    fn an_expiry_in_the_past_is_refused_rather_than_clamped() {
        let now = Timestamp::from_secs(2_000_000);
        let lifetime = Lifetime::new(now);
        assert_eq!(lifetime.clamp(now, now), None);
        assert_eq!(lifetime.clamp(Timestamp::from_secs(1), now), None);
        assert!(
            lifetime
                .clamp(now.saturating_add(Duration::from_secs(1)), now)
                .is_some()
        );
    }

    #[test]
    fn a_tampered_boundary_fails_restoration() {
        let created = Timestamp::from_secs(3600 * 100);
        let honest = Lifetime::new(created);
        assert_eq!(
            Lifetime::restore(created, honest.absolute_max_expiry()),
            Some(honest)
        );
        assert_eq!(
            Lifetime::restore(
                created,
                honest
                    .absolute_max_expiry()
                    .saturating_add(Duration::from_secs(1))
            ),
            None
        );
    }

    #[test]
    fn time_arithmetic_saturates_rather_than_wrapping() {
        assert_eq!(Timestamp::MAX.saturating_add(MAX_LIFETIME), Timestamp::MAX);
        assert_eq!(Timestamp::MAX.checked_add(Duration::from_secs(1)), None);
        assert_eq!(
            Timestamp::EPOCH.saturating_since(Timestamp::MAX),
            Duration::ZERO
        );
        assert_eq!(Duration::from_days(u64::MAX).as_secs(), u64::MAX);
    }

    #[test]
    fn durations_render_readably() {
        assert_eq!(Duration::from_secs(45).to_string(), "45s");
        assert_eq!(Duration::from_secs(90).to_string(), "1m");
        assert_eq!(Duration::from_secs(3660).to_string(), "1h01m");
        assert_eq!(MAX_LIFETIME.to_string(), "180d00h");
    }

    #[test]
    fn timestamps_round_trip_through_the_codec() {
        let t = Timestamp::from_secs(1_700_000_000);
        assert_eq!(Timestamp::from_canonical(&t.to_canonical()).unwrap(), t);
    }
}
