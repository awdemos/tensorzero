//! CLI argument definitions for the TensorZero Gateway.
//!
//! This file should remain minimal, containing only CLI argument struct definitions.
//! This constraint exists because CODEOWNERS requires specific review for CLI changes.

use clap::{Args, Parser};
use sqlx::types::chrono::{DateTime, Utc};
use std::net::SocketAddr;
use std::path::PathBuf;
use tensorzero_core::observability::LogFormat;

#[derive(Parser, Debug)]
#[command(version, about)]
pub struct GatewayArgs {
    /// Use all of the config files matching the specified glob pattern. Incompatible with `--default-config`
    #[arg(long)]
    pub config_file: Option<PathBuf>,

    /// Use a default config file. Incompatible with `--config-file`
    #[arg(long)]
    pub default_config: bool,

    /// Sets the log format used for all gateway logs.
    #[arg(long)]
    #[arg(value_enum)]
    #[clap(default_value_t = LogFormat::default())]
    pub log_format: LogFormat,

    /// Sets the socket address the gateway will bind to (e.g., "127.0.0.1:8080").
    #[arg(long, env = "TENSORZERO_GATEWAY_BIND_ADDRESS")]
    pub bind_address: Option<SocketAddr>,

    /// These commands trigger some workflow then exit without launching the gateway.
    #[command(flatten)]
    pub early_exit_commands: EarlyExitCommands,

    /// These arguments influence the execution of early exit "command" arguments.
    #[command(flatten)]
    pub early_exit_command_arguments: EarlyExitCommandArguments,
}

#[derive(Args, Debug)]
#[group(multiple = false)]
pub struct EarlyExitCommands {
    /// Run ClickHouse migrations manually then exit.
    #[arg(long, alias = "run-migrations")] // TODO: remove (deprecated)
    pub run_clickhouse_migrations: bool,

    /// Run Postgres migrations manually then exit.
    #[arg(long)]
    pub run_postgres_migrations: bool,

    /// Create an API key then exit.
    #[arg(long)]
    pub create_api_key: bool,

    /// Disable an API key using its public ID then exit.
    #[arg(long, value_name = "PUBLIC_ID")]
    pub disable_api_key: Option<String>,

    /// Validate the config file then exit.
    #[arg(long)]
    pub validate_and_exit: bool,

    /// Load config files matching the specified glob pattern, store the config in the database, then exit.
    #[arg(long, value_name = "CONFIG_GLOB", conflicts_with_all = ["config_file", "default_config"])]
    pub migrate_config: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct EarlyExitCommandArguments {
    /// Specify the expiration date-time for the created API key. Requires --create-api-key to also
    /// be set.
    #[arg(long, requires = "create_api_key", value_name = "DATETIME")]
    pub expiration: Option<DateTime<Utc>>,

    /// Organization (tenant) the created API key belongs to. Each customer gets
    /// their own organization so usage, limits, and observability stay distinct.
    /// Requires --create-api-key to also be set.
    #[arg(long, requires = "create_api_key", value_name = "NAME")]
    pub key_organization: Option<String>,

    /// Workspace within the organization the created API key belongs to.
    /// Requires --create-api-key to also be set.
    #[arg(long, requires = "create_api_key", value_name = "NAME")]
    pub key_workspace: Option<String>,

    /// Human-readable description for the created API key (e.g. customer name).
    /// Requires --create-api-key to also be set.
    #[arg(long, requires = "create_api_key", value_name = "TEXT")]
    pub key_description: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use googletest::prelude::*;

    #[gtest]
    fn test_create_api_key_tenant_flags_parse() {
        let args = GatewayArgs::try_parse_from([
            "gateway",
            "--create-api-key",
            "--key-organization",
            "acme-corp",
            "--key-workspace",
            "production",
            "--key-description",
            "Acme Corp — launched 2026-12-21",
        ])
        .expect("tenant flags should parse with --create-api-key");

        expect_that!(args.early_exit_commands.create_api_key, eq(true));
        expect_that!(
            args.early_exit_command_arguments.key_organization,
            some(eq(&"acme-corp".to_string()))
        );
        expect_that!(
            args.early_exit_command_arguments.key_workspace,
            some(eq(&"production".to_string()))
        );
    }

    #[gtest]
    fn test_tenant_flags_require_create_api_key() {
        // A forgotten --create-api-key must fail loudly at parse time rather
        // than silently minting a key into the default organization.
        let error = GatewayArgs::try_parse_from(["gateway", "--key-organization", "acme-corp"])
            .expect_err("--key-organization without --create-api-key should fail");
        expect_that!(error.to_string().contains("create-api-key"), eq(true));

        let error2 = GatewayArgs::try_parse_from(["gateway", "--key-workspace", "prod"])
            .expect_err("--key-workspace without --create-api-key should fail");
        expect_that!(error2.to_string().contains("create-api-key"), eq(true));
    }

    #[gtest]
    fn test_migrate_config_accepts_a_glob_argument() {
        let args = GatewayArgs::try_parse_from(["gateway", "--migrate-config", "config/*.toml"])
            .expect("`--migrate-config` should parse with a path argument");

        expect_that!(
            args.early_exit_commands.migrate_config,
            some(eq(&PathBuf::from("config/*.toml")))
        );
    }

    #[gtest]
    fn test_migrate_config_conflicts_with_config_file() {
        let error = GatewayArgs::try_parse_from([
            "gateway",
            "--migrate-config",
            "config/*.toml",
            "--config-file",
            "other.toml",
        ])
        .expect_err("`--migrate-config` should conflict with `--config-file`");

        expect_that!(error.kind(), eq(clap::error::ErrorKind::ArgumentConflict));
    }

    #[gtest]
    fn test_migrate_config_conflicts_with_default_config() {
        let error = GatewayArgs::try_parse_from([
            "gateway",
            "--migrate-config",
            "config/*.toml",
            "--default-config",
        ])
        .expect_err("`--migrate-config` should conflict with `--default-config`");

        expect_that!(error.kind(), eq(clap::error::ErrorKind::ArgumentConflict));
    }
}
