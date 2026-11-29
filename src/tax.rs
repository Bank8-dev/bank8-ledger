// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
// SPDX-License-Identifier: Apache-2.0

//! Withholding tax.
//!
//! When a bank pays a customer interest, many jurisdictions require it to
//! withhold a portion and remit it to the revenue authority. The bank never
//! owned that money: it was the customer's, is now the authority's, and the bank
//! is holding it in between. That is why it posts to a liability (*Tax Payable*)
//! and not to income - booking it as income would overstate the bank's own
//! earnings by the tax it merely collects.
//!
//! # Why the rules are data
//!
//! Rates, thresholds, the taxable base and the remitting authority are all
//! jurisdictional. Canada withholds 15% on non-resident interest; other regimes
//! differ, and treaty rates differ again per counterparty country. Baking any of
//! that in would mean a redeploy to open a branch in a new market - the same
//! mistake the reference implementation makes with interest calculation. The
//! product carries a `withholding_tax` parameter and this module interprets it.
//!
//! # Tax is due when value is paid, not when it is earned
//!
//! Withholding applies at the point a customer actually receives the money -
//! interest application, not accrual. Accruing tax against interest that has not
//! been paid would create a liability before the event that creates it.

use rust_decimal::Decimal;

/// Which amount the tax is applied to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaxableBase {
    /// Withhold on interest paid to the customer.
    Interest,
    /// Withhold on fee income recognised.
    Fees,
    /// Withhold on the gross of interest and fees.
    InterestAndFees,
    /// Withhold on a distribution of profit to equity holders. Same mechanism
    /// as interest withholding - a payment is split and the tax held for the
    /// authority - but a different base, so a product can withhold on dividends
    /// without withholding on interest.
    Dividends,
}

impl TaxableBase {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "interest" => Some(Self::Interest),
            "fees" | "fee" => Some(Self::Fees),
            "interest_and_fees" | "both" | "gross" => Some(Self::InterestAndFees),
            "dividends" | "dividend" | "distribution" => Some(Self::Dividends),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Interest => "interest",
            Self::Fees => "fees",
            Self::InterestAndFees => "interest_and_fees",
            Self::Dividends => "dividends",
        }
    }
}

/// A jurisdiction's withholding rule, as carried on the product.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithholdingRule {
    /// Rate as a fraction (0.15 = 15%).
    pub rate: Decimal,
    pub applies_to: TaxableBase,
    /// Tax is only withheld once the payment reaches this amount. Zero means
    /// withhold from the first unit.
    pub threshold: Decimal,
    /// The authority the money is owed to, recorded on every withholding so a
    /// remittance report can be produced by authority.
    pub jurisdiction: String,
    /// Currency scale for rounding.
    pub scale: u32,
}

/// Why a withholding could not be computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaxError {
    /// A negative rate would mean the bank pays the tax for the customer.
    NegativeRate { rate: Decimal },
    /// A rate above 100% would withhold more than the payment itself.
    RateAboveOne { rate: Decimal },
    /// A negative threshold makes no sense: it would withhold from nothing.
    NegativeThreshold { threshold: Decimal },
    /// No jurisdiction recorded, so the money cannot be remitted to anyone.
    MissingJurisdiction,
}

impl std::fmt::Display for TaxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NegativeRate { rate } => write!(f, "withholding rate {rate} is negative"),
            Self::RateAboveOne { rate } => {
                write!(f, "withholding rate {rate} exceeds 100% of the payment")
            }
            Self::NegativeThreshold { threshold } => {
                write!(f, "threshold {threshold} is negative")
            }
            Self::MissingJurisdiction => write!(
                f,
                "a withholding rule must name its jurisdiction, or the money cannot be remitted"
            ),
        }
    }
}

impl std::error::Error for TaxError {}

/// A computed withholding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withholding {
    /// The amount withheld.
    pub amount: Decimal,
    /// What the customer actually receives: the payment less the withholding.
    pub net: Decimal,
    /// The base the tax was computed on, for the audit trail.
    pub base: Decimal,
    pub jurisdiction: String,
}

impl Withholding {
    /// Whether anything was actually withheld. A zero withholding is a real
    /// outcome (below threshold, or a zero rate) and must be distinguishable
    /// from "no rule applied".
    pub fn is_zero(&self) -> bool {
        self.amount.is_zero()
    }
}

fn round_to(value: Decimal, scale: u32) -> Decimal {
    value.round_dp(scale)
}

impl WithholdingRule {
    /// Validate the rule before it is used to compute anything.
    pub fn validate(&self) -> Result<(), TaxError> {
        if self.rate < Decimal::ZERO {
            return Err(TaxError::NegativeRate { rate: self.rate });
        }
        if self.rate > Decimal::ONE {
            return Err(TaxError::RateAboveOne { rate: self.rate });
        }
        if self.threshold < Decimal::ZERO {
            return Err(TaxError::NegativeThreshold {
                threshold: self.threshold,
            });
        }
        if self.jurisdiction.trim().is_empty() {
            return Err(TaxError::MissingJurisdiction);
        }
        Ok(())
    }

    /// Whether this rule applies to a payment of `interest` and `fees`.
    ///
    /// Returns the base the tax is computed on, or `None` when the rule's base
    /// does not match the payment, or the payment is below the threshold.
    pub fn base_for(&self, interest: Decimal, fees: Decimal) -> Option<Decimal> {
        let base = match self.applies_to {
            TaxableBase::Interest => interest,
            TaxableBase::Fees => fees,
            TaxableBase::InterestAndFees => interest + fees,
            // A dividend rule is not an interest rule. A caller withholding on an
            // interest payment passes `interest` here, so returning `None` keeps
            // the two apart: configuring dividend withholding must not start
            // taxing interest, and vice versa. `withhold_on_dividend` is the
            // entry point that supplies a dividend base.
            TaxableBase::Dividends => return None,
        };
        // A non-positive base is not taxable, and a payment below the threshold
        // attracts no withholding.
        if base <= Decimal::ZERO || base < self.threshold {
            return None;
        }
        Some(base)
    }

    /// Withhold from a payment of `interest` and `fees`.
    ///
    /// Returns `None` when the rule does not apply to this payment, so a caller
    /// can distinguish "no tax due" from "no rule" without inventing a zero.
    pub fn withhold(
        &self,
        interest: Decimal,
        fees: Decimal,
    ) -> Result<Option<Withholding>, TaxError> {
        self.validate()?;
        let Some(base) = self.base_for(interest, fees) else {
            return Ok(None);
        };
        let amount = round_to(base * self.rate, self.scale);
        // Tax can never exceed the payment it is taken from - a rounding edge at
        // a rate of exactly 100% must not produce a negative net.
        let amount = amount.min(base);
        Ok(Some(Withholding {
            amount,
            net: round_to(base - amount, self.scale),
            base,
            jurisdiction: self.jurisdiction.clone(),
        }))
    }

    /// Withhold from a single holder's dividend allocation.
    ///
    /// Separate from [`withhold`] rather than reusing it with a shifted argument
    /// because the base is explicit here: the caller has already decided this
    /// amount is a distribution, so there is no ambiguity about which figure is
    /// being taxed. Returns `None` when the rule does not target dividends, or
    /// when the allocation is below the threshold.
    pub fn withhold_on_dividend(&self, gross: Decimal) -> Result<Option<Withholding>, TaxError> {
        self.validate()?;
        if self.applies_to != TaxableBase::Dividends {
            return Ok(None);
        }
        if gross <= Decimal::ZERO || gross < self.threshold {
            return Ok(None);
        }
        let amount = round_to(gross * self.rate, self.scale).min(gross);
        Ok(Some(Withholding {
            amount,
            net: round_to(gross - amount, self.scale),
            base: gross,
            jurisdiction: self.jurisdiction.clone(),
        }))
    }
}

/// Parse a `withholding_tax` product parameter.
///
/// Shape: `{ "rate": "0.15", "applies_to": "interest", "threshold": "0",
/// "jurisdiction": "CA" }`. Money and rates are strings for the same reason
/// everywhere else in bank8: a JSON number is a double to most readers.
///
/// Returns `None` when the parameter is absent - a product with no withholding
/// rule simply has no withholding, which is the default for a domestic deposit.
pub fn parse_rule(
    parameters: &serde_json::Value,
    scale: u32,
) -> Option<Result<WithholdingRule, TaxError>> {
    let raw = parameters.get("withholding_tax")?;
    // An explicit `false` or `null` is a deliberate "no tax", not a malformed rule.
    if raw.is_null() || raw == &serde_json::Value::Bool(false) {
        return None;
    }
    let rate = raw
        .get("rate")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<Decimal>().ok())
        .unwrap_or(Decimal::ZERO);
    let applies_to = raw
        .get("applies_to")
        .and_then(|v| v.as_str())
        .and_then(TaxableBase::parse)
        .unwrap_or(TaxableBase::Interest);
    let threshold = raw
        .get("threshold")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<Decimal>().ok())
        .unwrap_or(Decimal::ZERO);
    let jurisdiction = raw
        .get("jurisdiction")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Some(Ok(WithholdingRule {
        rate,
        applies_to,
        threshold,
        jurisdiction,
        scale,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Decimal {
        s.parse().expect("decimal literal")
    }

    fn rule(rate: &str, base: TaxableBase) -> WithholdingRule {
        WithholdingRule {
            rate: d(rate),
            applies_to: base,
            threshold: Decimal::ZERO,
            jurisdiction: "CA".into(),
            scale: 2,
        }
    }

    #[test]
    fn withholding_is_the_rate_times_the_base() {
        let r = rule("0.15", TaxableBase::Interest);
        let w = r
            .withhold(d("1000"), Decimal::ZERO)
            .expect("ok")
            .expect("some");
        assert_eq!(w.amount, d("150.00"));
        assert_eq!(w.net, d("850.00"), "the customer receives the remainder");
        assert_eq!(w.base, d("1000"));
        assert_eq!(w.jurisdiction, "CA");
    }

    #[test]
    fn the_net_plus_the_tax_equals_the_payment() {
        // Conservation: withholding splits a payment, it does not shrink it.
        let r = rule("0.15", TaxableBase::Interest);
        let w = r
            .withhold(d("1234.56"), Decimal::ZERO)
            .expect("ok")
            .expect("some");
        assert_eq!(w.amount + w.net, d("1234.56"));
    }

    #[test]
    fn a_rate_of_exactly_one_hundred_percent_leaves_zero_net_not_a_debt() {
        let r = rule("1", TaxableBase::Interest);
        let w = r
            .withhold(d("100"), Decimal::ZERO)
            .expect("ok")
            .expect("some");
        assert_eq!(w.amount, d("100.00"));
        assert_eq!(w.net, Decimal::ZERO);
    }

    #[test]
    fn a_zero_rate_withholds_nothing_but_is_a_real_zero() {
        let r = rule("0", TaxableBase::Interest);
        let w = r
            .withhold(d("1000"), Decimal::ZERO)
            .expect("ok")
            .expect("some");
        assert_eq!(w.amount, Decimal::ZERO);
        assert!(w.is_zero());
        assert_eq!(w.net, d("1000.00"));
    }

    #[test]
    fn tax_on_interest_ignores_fees() {
        let r = rule("0.20", TaxableBase::Interest);
        let w = r.withhold(d("500"), d("5000")).expect("ok").expect("some");
        assert_eq!(w.base, d("500"), "only the interest is taxable");
        assert_eq!(w.amount, d("100.00"));
    }

    #[test]
    fn tax_on_fees_ignores_interest() {
        let r = rule("0.20", TaxableBase::Fees);
        let w = r.withhold(d("5000"), d("500")).expect("ok").expect("some");
        assert_eq!(w.base, d("500"));
    }

    #[test]
    fn tax_on_both_uses_the_gross() {
        let r = rule("0.10", TaxableBase::InterestAndFees);
        let w = r.withhold(d("500"), d("500")).expect("ok").expect("some");
        assert_eq!(w.base, d("1000"));
        assert_eq!(w.amount, d("100.00"));
    }

    #[test]
    fn a_payment_below_the_threshold_attracts_no_withholding() {
        let mut r = rule("0.15", TaxableBase::Interest);
        r.threshold = d("200");
        assert!(
            r.withhold(d("150"), Decimal::ZERO).expect("ok").is_none(),
            "below the threshold there is nothing to withhold"
        );
        // Exactly at the threshold does attract tax.
        assert!(r.withhold(d("200"), Decimal::ZERO).expect("ok").is_some());
    }

    #[test]
    fn a_non_positive_base_is_not_taxable() {
        let r = rule("0.15", TaxableBase::Interest);
        assert!(r
            .withhold(Decimal::ZERO, Decimal::ZERO)
            .expect("ok")
            .is_none());
        assert!(r.withhold(d("-100"), Decimal::ZERO).expect("ok").is_none());
    }

    #[test]
    fn a_negative_rate_is_refused() {
        let r = rule("-0.15", TaxableBase::Interest);
        assert!(matches!(
            r.withhold(d("1000"), Decimal::ZERO),
            Err(TaxError::NegativeRate { .. })
        ));
    }

    #[test]
    fn a_rate_above_one_hundred_percent_is_refused() {
        let r = rule("1.5", TaxableBase::Interest);
        assert!(matches!(
            r.withhold(d("1000"), Decimal::ZERO),
            Err(TaxError::RateAboveOne { .. })
        ));
    }

    #[test]
    fn a_missing_jurisdiction_is_refused() {
        // Without an authority the money cannot be remitted, so the rule is
        // unusable rather than merely incomplete.
        let mut r = rule("0.15", TaxableBase::Interest);
        r.jurisdiction = "  ".into();
        assert_eq!(r.validate(), Err(TaxError::MissingJurisdiction));
    }

    #[test]
    fn an_absent_parameter_means_no_withholding() {
        let params = serde_json::json!({ "interest_rate": "0.05" });
        assert!(parse_rule(&params, 2).is_none());
    }

    #[test]
    fn an_explicit_false_is_no_tax_not_a_malformed_rule() {
        for v in [serde_json::json!(false), serde_json::Value::Null] {
            let params = serde_json::json!({ "withholding_tax": v });
            assert!(parse_rule(&params, 2).is_none());
        }
    }

    #[test]
    fn the_documented_parameter_shape_parses() {
        let params = serde_json::json!({
            "withholding_tax": {
                "rate": "0.15",
                "applies_to": "interest",
                "threshold": "10",
                "jurisdiction": "CA"
            }
        });
        let parsed = parse_rule(&params, 2).expect("present").expect("valid");
        assert_eq!(parsed.rate, d("0.15"));
        assert_eq!(parsed.applies_to, TaxableBase::Interest);
        assert_eq!(parsed.threshold, d("10"));
        assert_eq!(parsed.jurisdiction, "CA");
        // And it computes.
        let w = parsed
            .withhold(d("1000"), Decimal::ZERO)
            .expect("ok")
            .expect("some");
        assert_eq!(w.amount, d("150.00"));
    }

    #[test]
    fn taxable_base_round_trips_and_rejects_nonsense() {
        for b in [
            TaxableBase::Interest,
            TaxableBase::Fees,
            TaxableBase::InterestAndFees,
            TaxableBase::Dividends,
        ] {
            assert_eq!(TaxableBase::parse(b.as_str()), Some(b));
        }
        // This assertion used to require `parse("dividends") == None`, which was
        // correct only while dividends did not exist. Now that a distribution is
        // a real taxable base the expectation inverts - keeping the old one would
        // silently prevent dividend withholding.
        assert_eq!(
            TaxableBase::parse("dividends"),
            Some(TaxableBase::Dividends)
        );
        assert_eq!(TaxableBase::parse("nonsense"), None);
    }

    #[test]
    fn rounding_is_to_the_currency_scale() {
        // 0.15 * 33.33 = 4.9995 -> 5.00 at scale 2.
        let r = rule("0.15", TaxableBase::Interest);
        let w = r
            .withhold(d("33.33"), Decimal::ZERO)
            .expect("ok")
            .expect("some");
        assert_eq!(w.amount, d("5.00"));
        assert_eq!(w.net, d("28.33"));
    }

    #[test]
    fn a_dividend_rule_withholds_on_a_distribution() {
        let r = rule("0.25", TaxableBase::Dividends);
        let w = r.withhold_on_dividend(d("400")).expect("ok").expect("some");
        assert_eq!(w.amount, d("100.00"));
        assert_eq!(w.net, d("300.00"));
        assert_eq!(w.base, d("400"));
    }

    #[test]
    fn a_dividend_rule_does_not_tax_interest() {
        // The most likely regression: configuring dividend withholding must not
        // start withholding on interest, because both reach `withhold`.
        let r = rule("0.25", TaxableBase::Dividends);
        assert_eq!(
            r.withhold(d("1000"), Decimal::ZERO).expect("ok"),
            None,
            "a dividends-targeted rule must not apply to an interest payment"
        );
    }

    #[test]
    fn an_interest_rule_does_not_tax_a_dividend() {
        let r = rule("0.15", TaxableBase::Interest);
        assert_eq!(
            r.withhold_on_dividend(d("400")).expect("ok"),
            None,
            "an interest-targeted rule must not apply to a distribution"
        );
    }

    #[test]
    fn dividend_net_plus_tax_equals_the_allocation() {
        // Conservation per holder: the split does not shrink the distribution.
        let r = rule("0.33", TaxableBase::Dividends);
        for gross in ["400", "1234.56", "0.03", "999999.99"] {
            let w = r.withhold_on_dividend(d(gross)).expect("ok").expect("some");
            assert_eq!(w.amount + w.net, d(gross), "splits {gross} exactly");
        }
    }

    #[test]
    fn a_dividend_below_the_threshold_is_not_taxed() {
        let mut r = rule("0.25", TaxableBase::Dividends);
        r.threshold = d("100");
        assert_eq!(r.withhold_on_dividend(d("99.99")).expect("ok"), None);
        assert!(r.withhold_on_dividend(d("100")).expect("ok").is_some());
    }
}
