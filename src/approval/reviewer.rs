/// Identifies a human reviewer in the approval workflow.
///
/// This identifier represents identity, not proof of authentication.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReviewerId(String);

impl ReviewerId {
    /// Creates a reviewer identifier after validating and trimming it.
    pub fn new(id: impl Into<String>) -> Result<Self, ReviewerIdError> {
        let id = id.into();

        if id.trim().is_empty() {
            return Err(ReviewerIdError::EmptyReviewerId);
        }

        Ok(Self(id.trim().to_owned()))
    }

    /// Returns the reviewer identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Errors produced during reviewer identifier validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewerIdError {
    EmptyReviewerId,
}
