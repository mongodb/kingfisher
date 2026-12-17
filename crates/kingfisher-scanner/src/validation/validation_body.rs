//! Storage for validation response bodies.

/// Storage for validation response payloads.
/// `None` avoids heap allocation when validation is disabled or produces no body.
pub type ValidationResponseBody = Option<Box<str>>;

/// Create a ValidationResponseBody from a string.
#[inline]
pub fn from_string(body: impl Into<String>) -> ValidationResponseBody {
    let body = body.into();
    if body.is_empty() { None } else { Some(body.into_boxed_str()) }
}

/// Get the response body as a string slice.
#[inline]
pub fn as_str(body: &ValidationResponseBody) -> &str {
    body.as_deref().unwrap_or("")
}

/// Clone the response body to a String.
#[inline]
pub fn clone_as_string(body: &ValidationResponseBody) -> String {
    as_str(body).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_string_returns_none() {
        let body = from_string("");
        assert!(body.is_none());
    }

    #[test]
    fn non_empty_string_returns_some() {
        let body = from_string("test");
        assert!(body.is_some());
        assert_eq!(as_str(&body), "test");
    }

    #[test]
    fn clone_as_string_works() {
        let body = from_string("hello");
        assert_eq!(clone_as_string(&body), "hello");
    }
}
