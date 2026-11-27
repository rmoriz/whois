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

#[derive(Debug)]
pub struct DisclaimerFilter {
    state: State,
}

impl DisclaimerFilter {
    pub fn new(enabled: bool) -> Self {
        Self {
            state: if enabled {
                State::NotStarted
            } else {
                State::Disabled
            },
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
                Some(end) if end.is_empty() => {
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
