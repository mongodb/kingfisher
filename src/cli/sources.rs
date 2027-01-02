//! Tracks which CLI flags were explicitly supplied by the user (via command line or environment)
//! along with raw flag strings where config serialization needs the exact input form.

/// Origin of a user-supplied CLI option value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ArgSource {
    CommandLine,
    EnvVariable,
}

/// Lightweight replacement for `clap::ArgMatches` value-source queries used by config precedence
/// (`src/app/config.rs`) and `config init` (`src/app/config_init.rs`).
#[derive(Clone, Debug, Default)]
pub struct ArgSources {
    sources: Vec<(&'static str, ArgSource)>,
    raw: Vec<(&'static str, String)>,
    nested: Vec<(&'static str, &'static str)>,
}

impl ArgSources {
    pub fn set_cli(&mut self, id: &'static str) {
        if let Some((_, existing)) = self.sources.iter_mut().find(|(k, _)| *k == id) {
            *existing = ArgSource::CommandLine;
        } else {
            self.sources.push((id, ArgSource::CommandLine));
        }
    }

    pub fn set_env(&mut self, id: &'static str) {
        if !self.sources.iter().any(|(k, _)| *k == id) {
            self.sources.push((id, ArgSource::EnvVariable));
        }
    }

    pub fn set_cli_raw(&mut self, id: &'static str, raw: String) {
        self.set_cli(id);
        if let Some((_, existing)) = self.raw.iter_mut().find(|(k, _)| *k == id) {
            *existing = raw;
        } else {
            self.raw.push((id, raw));
        }
    }

    pub fn set_nested_cli(&mut self, subcommand: &'static str, id: &'static str) {
        if !self.nested.iter().any(|(sub, key)| *sub == subcommand && *key == id) {
            self.nested.push((subcommand, id));
        }
    }

    pub fn source(&self, id: &str) -> Option<ArgSource> {
        self.sources.iter().find(|(k, _)| *k == id).map(|(_, source)| *source)
    }

    pub fn is_user_set(&self, id: &str) -> bool {
        self.source(id).is_some()
    }

    pub fn is_cli(&self, id: &str) -> bool {
        self.source(id) == Some(ArgSource::CommandLine)
    }

    pub fn raw_str(&self, id: &str) -> Option<&str> {
        self.raw.iter().find(|(k, _)| *k == id).map(|(_, value)| value.as_str())
    }

    pub fn nested_is_user_set(&self, subcommand: &str, id: &str) -> bool {
        self.nested.iter().any(|(sub, key)| *sub == subcommand && *key == id)
    }
}
