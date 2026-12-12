/// Represents the reason provided by a human reviewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewReason(String);

impl ReviewReason {
    /// Creates a review reason after validating and trimming it.
    pub fn new(reason: impl Into<String>) -> Result<Self, ReviewReasonError> {
        let reason = reason.into();

        if reason.trim().is_empty() {
            return Err(ReviewReasonError::EmptyReason);
        }

        Ok(Self(reason.trim().to_owned()))
    }

    /// Returns the review reason as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Errors produced during review reason validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewReasonError {
    EmptyReason,
}
