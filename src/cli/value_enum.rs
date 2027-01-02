//! Zero-`clap` CLI enum parsing and canonical display names.

/// Trait for CLI option enums replacing `#[derive(clap::ValueEnum)]`.
pub trait CliValueEnum: Copy + Sized + 'static {
    #[cfg(test)]
    fn variants() -> &'static [Self];
    fn canonical_name(self) -> &'static str;
    fn possible_values() -> &'static str;
    fn lookup_cli_index(value: &str) -> Option<u8>;
    fn from_cli_index(index: u8) -> Self;
    fn parse_cli(value: &str) -> Result<Self, String> {
        match Self::lookup_cli_index(value) {
            Some(index) => Ok(Self::from_cli_index(index)),
            None => Err(invalid_cli_enum_value(value, Self::possible_values())),
        }
    }
}

#[inline(never)]
pub(crate) fn invalid_cli_enum_value(value: &str, possible: &str) -> String {
    format!("invalid value '{value}' [possible values: {possible}]")
}

macro_rules! join_cli_literals {
    ($first:literal $(, $rest:literal)*) => {
        concat!($first $(, ", ", $rest)*)
    };
}
pub(crate) use join_cli_literals;

macro_rules! lookup_cli_index_arms {
    ($value:expr, $idx:expr,) => {
        None
    };
    ($value:expr, $idx:expr, $name:literal $( | $alias:literal )* ; $($rest:tt)*) => {
        if matches!($value, $name $( | $alias )*) {
            Some($idx)
        } else {
            $crate::cli::value_enum::lookup_cli_index_arms!($value, ($idx) + 1u8, $($rest)*)
        }
    };
}
pub(crate) use lookup_cli_index_arms;

/// Implement `CliValueEnum`, `Display`, and `FromStr` for a CLI enum using its exact canonical
/// kebab-case/lowercase names and optional parse aliases.
macro_rules! impl_cli_enum {
    (
        $ty:ty {
            $( $variant:ident => $name:literal $( | $alias:literal )* ),+ $(,)?
        }
    ) => {
        impl $crate::cli::value_enum::CliValueEnum for $ty {
            #[cfg(test)]
            fn variants() -> &'static [Self] {
                &[$( Self::$variant ),+]
            }

            fn canonical_name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            fn possible_values() -> &'static str {
                $crate::cli::value_enum::join_cli_literals!($($name),+)
            }

            fn lookup_cli_index(value: &str) -> Option<u8> {
                $crate::cli::value_enum::lookup_cli_index_arms!(
                    value,
                    0u8,
                    $( $name $( | $alias )* ; )+
                )
            }

            fn from_cli_index(index: u8) -> Self {
                const ALL: &[$ty] = &[$( <$ty>::$variant ),+];
                ALL[usize::from(index)]
            }
        }

        impl std::fmt::Display for $ty {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(<Self as $crate::cli::value_enum::CliValueEnum>::canonical_name(*self))
            }
        }

        impl std::str::FromStr for $ty {
            type Err = String;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                <Self as $crate::cli::value_enum::CliValueEnum>::parse_cli(value)
            }
        }
    };
}

pub(crate) use impl_cli_enum;

#[cfg(test)]
mod tests {
    use std::fmt::Display;

    use super::CliValueEnum;
    use crate::cli::{
        commands::{access_map, azure, bitbucket, gitea, github, gitlab, output, rules, scan},
        global,
    };

    fn assert_names<V: CliValueEnum + Display>(expected: &[&str]) {
        let variants = V::variants();
        assert_eq!(variants.len(), expected.len());
        for (variant, expected) in variants.iter().zip(expected) {
            assert_eq!(variant.to_string(), *expected);
            assert_eq!(variant.canonical_name(), *expected);
            assert_eq!(V::parse_cli(expected).unwrap().to_string(), *expected);
        }
    }

    #[test]
    fn cli_enum_display_preserves_all_existing_names() {
        assert_names::<access_map::AccessMapOutputFormat>(&["json", "html"]);
        assert_names::<azure::AzureRepoType>(&["source", "fork", "all"]);
        assert_names::<azure::AzureOutputFormat>(&["pretty", "json", "jsonl", "bson", "sarif"]);
        assert_names::<bitbucket::BitbucketRepoType>(&["source", "fork", "all"]);
        assert_names::<gitea::GiteaRepoType>(&["source", "fork", "all"]);
        assert_names::<github::GitHubRepoType>(&["source", "fork", "all"]);
        assert_names::<github::GitHubOutputFormat>(&["pretty", "json", "jsonl", "bson", "sarif"]);
        assert_names::<github::GitCloneMode>(&["bare", "mirror"]);
        assert_names::<github::GitHistoryMode>(&["full", "none"]);
        assert_names::<gitlab::GitLabRepoType>(&["all", "owner", "member"]);
        assert_names::<output::ReportOutputFormat>(&[
            "pretty", "json", "jsonl", "bson", "toon", "sarif", "html",
        ]);
        assert_names::<output::GitHubOutputFormat>(&["pretty", "json", "jsonl", "bson", "sarif"]);
        assert_names::<rules::RulesListOutputFormat>(&["pretty", "json"]);
        assert_names::<scan::ConfidenceLevel>(&["low", "medium", "high"]);
        assert_names::<scan::ValidationFilter>(&["all", "active", "actionable"]);
        assert_names::<global::Mode>(&["auto", "never", "always"]);
        assert_names::<global::TlsMode>(&["strict", "lax", "off"]);
    }

    #[test]
    fn display_uses_canonical_names_not_aliases() {
        #[derive(Copy, Clone)]
        enum Naming {
            ReadOnly,
            Explicit,
        }
        super::impl_cli_enum!(Naming {
            ReadOnly => "read-only",
            Explicit => "custom-name" | "old-name",
        });

        assert_names::<Naming>(&["read-only", "custom-name"]);
        assert_eq!(Naming::parse_cli("old-name").unwrap().to_string(), "custom-name");
    }

    #[test]
    fn repository_aliases_display_the_canonical_name() {
        assert_eq!(github::GitHubRepoType::parse_cli("forks").unwrap().to_string(), "fork");
        assert_eq!(gitea::GiteaRepoType::parse_cli("forks").unwrap().to_string(), "fork");
        assert_eq!(bitbucket::BitbucketRepoType::parse_cli("forks").unwrap().to_string(), "fork");
    }
}
