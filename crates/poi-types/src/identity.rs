use core::fmt;

macro_rules! string_id {
    ($name:ident) => {
        #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, EmptyIdentifier> {
                let value = value.into();
                if value.trim().is_empty() {
                    return Err(EmptyIdentifier);
                }
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

/// Returned when an identifier is constructed from an empty string.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmptyIdentifier;

impl fmt::Display for EmptyIdentifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("identifier must not be empty")
    }
}

impl std::error::Error for EmptyIdentifier {}

string_id!(InvariantId);
string_id!(SubjectId);
string_id!(EvidenceId);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_reject_empty_values() {
        assert!(InvariantId::new("").is_err());
        assert!(SubjectId::new("   ").is_err());
    }

    #[test]
    fn identifiers_preserve_the_supplied_value() {
        let id = InvariantId::new("identity.integrity.v1").unwrap();
        assert_eq!(id.as_str(), "identity.integrity.v1");
        assert_eq!(id.to_string(), "identity.integrity.v1");
    }
}
