//! Compatibility for CLI YAML files with unquoted string fields.
use anyhow::Result;
use serde::{Deserialize, de::DeserializeOwned};
use yaml_serde::Value;

pub(crate) fn parse<T: DeserializeOwned>(input: &[u8]) -> Result<T> {
    let json = kingfisher_rules::yaml_slice_to_json_vec(input)?;
    match serde_json::from_slice(&json) {
        Ok(value) => Ok(value),
        Err(error) => {
            // A generic YAML Value has already interpreted bare IDs, fingerprints and
            // patterns as numbers or booleans, and represents empty sections/lists as
            // JSON null. Ask the YAML reader for the original strings and empty
            // collections only on failure, keeping type checking on the JSON schema.
            if let Ok(mapping) = yaml_serde::from_slice::<Option<Mapping>>(input) {
                let value =
                    mapping.map_or_else(|| Value::Mapping(yaml_serde::Mapping::new()), |m| m.0);
                return Ok(serde_json::from_slice(&serde_json::to_vec(&value)?)?);
            }
            Err(error.into())
        }
    }
}

struct Mapping(Value);

impl<'de> Deserialize<'de> for Mapping {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Mapping;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a config or baseline mapping")
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Mapping, E> {
                Ok(Mapping(Value::Mapping(yaml_serde::Mapping::new())))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Mapping, A::Error> {
                let mut fields = yaml_serde::Mapping::new();
                while let Some(key) = map.next_key::<String>()? {
                    let value = match key.as_str() {
                        "scan" | "rules" | "validation" | "rps_per_rule" | "filters" | "output"
                        | "baseline" | "alerts" | "defaults" | "global" | "git"
                        | "ExactFindings" => map
                            .next_value::<Option<Mapping>>()?
                            .map_or_else(|| Value::Mapping(yaml_serde::Mapping::new()), |m| m.0),
                        "repositories" | "findings" | "matches" | "webhooks" => Value::Sequence(
                            map.next_value::<Option<Vec<Mapping>>>()?
                                .unwrap_or_default()
                                .into_iter()
                                .map(|m| m.0)
                                .collect(),
                        ),
                        "enabled"
                        | "disabled"
                        | "exclude"
                        | "excluded"
                        | "paths"
                        | "path_prefixes"
                        | "skip_path_prefixes"
                        | "file_extensions"
                        | "skip_file_extensions"
                        | "skip_words"
                        | "skip_regex"
                        | "extra_ignore_comments"
                        | "skip_aws_accounts"
                        | "enable_internal_ips_for"
                        | "endpoints" => Value::Sequence(
                            map.next_value::<Option<Vec<String>>>()?
                                .unwrap_or_default()
                                .into_iter()
                                .map(Value::String)
                                .collect(),
                        ),
                        "user_agent_suffix" | "path" => {
                            map.next_value::<Option<String>>()?.map_or(Value::Null, Value::String)
                        }
                        "id" | "filepath" | "fingerprint" | "rule_id" | "first_seen_at"
                        | "last_updated_at" | "lastupdated" => Value::String(map.next_value()?),
                        _ => map.next_value()?,
                    };
                    if fields.insert(Value::String(key), value).is_some() {
                        return Err(serde::de::Error::custom("duplicate YAML field"));
                    }
                }
                Ok(Mapping(Value::Mapping(fields)))
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}
