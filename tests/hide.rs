// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for the disclaimer filter.
use whois::whois::hide::DisclaimerFilter;

#[test]
fn hides_until_blank_line() {
    let mut f = DisclaimerFilter::new();
    assert!(f.hide_line(b"# Welcome to the OVH WHOIS Server"));
    assert!(f.hide_line(b"more"));
    assert!(!f.hide_line(b""));
    assert!(f.verified());
}

#[test]
fn disabled_passes_everything() {
    let mut f = DisclaimerFilter::disabled();
    assert!(!f.hide_line(b"It is not authorized to use this data"));
}

#[test]
fn to_the_end_variant() {
    let mut f = DisclaimerFilter::new();
    assert!(f.hide_line(b"The data in Networksolutions.com's WHOIS database"));
    assert!(f.hide_line(b"anything"));
    assert!(f.verified());
}

#[test]
fn changed_disclaimer_is_catastrophic() {
    let mut f = DisclaimerFilter::new();
    assert!(f.hide_line(b"Corporation Service Company(c) (CSC)  The Trusted Partner"));
    assert!(f.hide_line(b"anything"));
    assert!(!f.verified());
}
