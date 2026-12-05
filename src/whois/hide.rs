// SPDX-License-Identifier: GPL-2.0-or-later
//! Port of the `hide_line()` disclaimer state machine.

include!("hide_strings.rs");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Disabled,
    NotStarted,
    Hiding(usize),
    ToTheEnd,
}

/// Tracks disclaimer sections while a WHOIS response is being filtered.
#[derive(Debug)]
pub struct DisclaimerFilter {
    state: State,
}

impl DisclaimerFilter {
    /// Creates a filter that removes the known disclaimer sections.
    pub fn new() -> Self {
        Self {
            state: State::NotStarted,
        }
    }

    /// Creates a filter that passes every line through.
    pub fn disabled() -> Self {
        Self {
            state: State::Disabled,
        }
    }

    /// Returns true if this line must not be printed.
    pub fn hide_line(&mut self, line: &[u8]) -> bool {
        match self.state {
            State::Disabled => false,
            State::ToTheEnd => true,
            State::NotStarted => {
                for (index, (start, _)) in HIDE_STRINGS.iter().enumerate() {
                    if line.starts_with(start.as_bytes()) {
                        self.state = match HIDE_STRINGS[index].1 {
                            None => State::ToTheEnd,
                            Some(_) => State::Hiding(index),
                        };
                        return true;
                    }
                }
                false
            }
            State::Hiding(index) => match HIDE_STRINGS[index].1 {
                Some("") => {
                    if line.is_empty()
                        || line.first() == Some(&b'\n')
                        || line.first() == Some(&b'\r')
                    {
                        self.state = State::NotStarted;
                        false
                    } else {
                        true
                    }
                }
                Some(end) => {
                    if line.starts_with(end.as_bytes()) {
                        self.state = State::NotStarted;
                    }
                    true
                }
                None => {
                    self.state = State::ToTheEnd;
                    true
                }
            },
        }
    }

    /// False means the disclaimer text changed and the program should abort.
    pub fn verified(&self) -> bool {
        !matches!(self.state, State::Hiding(_))
    }
}

impl Default for DisclaimerFilter {
    fn default() -> Self {
        Self::new()
    }
}
