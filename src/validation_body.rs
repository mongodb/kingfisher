#[cfg(feature = "schemars")]
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Deserializer, Serializer};
use std::borrow::Cow;

pub use kingfisher_scanner::validation::{
    ValidationResponseBody, as_str, clone_as_string, from_string,
};

pub fn serialize<S>(body: &ValidationResponseBody, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(as_str(body))
}

pub fn deserialize<'de, D>(deserializer: D) -> Result<ValidationResponseBody, D::Error>
where
    D: Deserializer<'de>,
{
    let body: Cow<'de, str> = Deserialize::deserialize(deserializer)?;
    Ok(from_string(body))
}

#[cfg(feature = "schemars")]
pub fn schema(generator: &mut SchemaGenerator) -> Schema {
    String::json_schema(generator)
}
