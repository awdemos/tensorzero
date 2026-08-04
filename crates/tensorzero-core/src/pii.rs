//! PII redaction utilities for inference inputs and outputs.
//!
//! This module provides regex-based redaction that can be applied either before sending
//! data to a model provider (`upstream`) or before persisting it to the observability
//! datastore (`storage`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;

use crate::inference::types::{
    Input, InputMessage, InputMessageContent, ResolvedInput, ResolvedInputMessage,
    ResolvedInputMessageContent, StoredInput, StoredInputMessage, StoredInputMessageContent,
};

/// Where redaction should be applied.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiRedactionTarget {
    /// Redact only the copy that is sent to upstream model providers.
    Upstream,
    /// Redact only the copy that is stored in the observability datastore.
    #[default]
    Storage,
    /// Redact both upstream and stored copies.
    Both,
}

/// Configuration for PII redaction.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PiiRedactionConfig {
    /// Where to apply redaction.
    #[serde(default)]
    pub apply_to: PiiRedactionTarget,
    /// Explicit list of named patterns to enable. If omitted, all built-in patterns are used.
    #[serde(default)]
    pub patterns: Vec<String>,
}

/// Built-in PII patterns.
#[derive(Clone, Debug)]
struct RedactionPattern {
    name: &'static str,
    regex: regex::Regex,
    replacement: &'static str,
}

/// Applies configured PII redaction to text.
#[derive(Clone, Debug)]
pub struct PiiRedactor {
    patterns: Vec<RedactionPattern>,
    target: PiiRedactionTarget,
}

impl PiiRedactionConfig {
    /// Builds a redactor from this configuration.
    pub fn build(&self) -> Result<PiiRedactor, regex::Error> {
        PiiRedactor::new(self)
    }
}

impl PiiRedactor {
    fn built_in_patterns() -> Result<Vec<RedactionPattern>, regex::Error> {
        Ok(vec![
            RedactionPattern {
                name: "email",
                regex: regex::Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")?,
                replacement: "<REDACTED_EMAIL>",
            },
            RedactionPattern {
                name: "phone",
                regex: regex::Regex::new(r"\+?(?:\d[- \.]*){9,14}\d")?,
                replacement: "<REDACTED_PHONE>",
            },
            RedactionPattern {
                name: "ip",
                regex: regex::Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")?,
                replacement: "<REDACTED_IP>",
            },
            RedactionPattern {
                name: "ssn",
                regex: regex::Regex::new(r"\b\d{3}-\d{2}-\d{4}\b")?,
                replacement: "<REDACTED_SSN>",
            },
            RedactionPattern {
                name: "credit_card",
                regex: regex::Regex::new(r"\b(?:\d[ -]*?){13,16}\b")?,
                replacement: "<REDACTED_CC>",
            },
            RedactionPattern {
                name: "api_key",
                regex: regex::Regex::new(
                    r"\b(?:[a-z]+-)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
                )?,
                replacement: "<REDACTED_KEY>",
            },
            RedactionPattern {
                name: "github_token",
                regex: regex::Regex::new(
                    r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{36}|github_pat_[A-Za-z0-9_]{22,})\b",
                )?,
                replacement: "<REDACTED_GITHUB_TOKEN>",
            },
            RedactionPattern {
                name: "aws_access_key_id",
                regex: regex::Regex::new(r"\bAKIA[0-9A-Z]{16}\b")?,
                replacement: "<REDACTED_AWS_ACCESS_KEY_ID>",
            },
            RedactionPattern {
                name: "aws_secret_key",
                regex: regex::Regex::new(
                    r"(?i)\baws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*[A-Za-z0-9/+=]{20,40}\b",
                )?,
                replacement: "<REDACTED_AWS_SECRET_KEY>",
            },
            RedactionPattern {
                name: "password",
                regex: regex::Regex::new(r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*\S+")?,
                replacement: "<REDACTED_PASSWORD>",
            },
            RedactionPattern {
                name: "secret",
                regex: regex::Regex::new(
                    r"(?i)\b(?:secret|api[_-]?key|auth[_-]?token)\s*[:=]\s*[A-Za-z0-9_\-/+=]{8,}",
                )?,
                replacement: "<REDACTED_SECRET>",
            },
            RedactionPattern {
                name: "bearer_token",
                regex: regex::Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9_\-]+\b")?,
                replacement: "<REDACTED_BEARER_TOKEN>",
            },
        ])
    }

    /// Creates a redactor from configuration. Returns an error if any configured regex is invalid.
    pub fn new(config: &PiiRedactionConfig) -> Result<Self, regex::Error> {
        let built_ins = Self::built_in_patterns()?;
        let patterns = if config.patterns.is_empty() {
            built_ins
        } else {
            let mut selected = Vec::new();
            for name in &config.patterns {
                if let Some(pattern) = built_ins.iter().find(|p| p.name == name.as_str()) {
                    selected.push(pattern.clone());
                } else {
                    return Err(regex::Error::Syntax(format!(
                        "unknown PII redaction pattern: {name}"
                    )));
                }
            }
            selected
        };
        Ok(Self {
            patterns,
            target: config.apply_to,
        })
    }

    /// Returns true if this redactor should apply to the given target.
    pub fn applies_to(&self, target: PiiRedactionTarget) -> bool {
        matches!(
            (self.target, target),
            (PiiRedactionTarget::Both, _)
                | (PiiRedactionTarget::Storage, PiiRedactionTarget::Storage)
                | (PiiRedactionTarget::Upstream, PiiRedactionTarget::Upstream)
        )
    }

    /// Redacts a single string.
    pub fn redact<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let mut result: Cow<'_, str> = Cow::Borrowed(text);
        for pattern in &self.patterns {
            if let Cow::Owned(replaced) = pattern.regex.replace_all(&result, pattern.replacement) {
                result = Cow::Owned(replaced);
            }
        }
        result
    }

    /// Redacts a [`Value`] in place by recursively redacting every string.
    fn redact_value(&self, value: &mut Value) {
        match value {
            Value::String(s) => {
                *s = self.redact(s).into_owned();
            }
            Value::Array(arr) => {
                for item in arr {
                    self.redact_value(item);
                }
            }
            Value::Object(obj) => {
                for (_, v) in obj {
                    self.redact_value(v);
                }
            }
            _ => {}
        }
    }

    /// Redacts an [`Input`] in place.
    pub fn redact_input(&self, input: &mut Input) {
        if let Some(system) = input.system.as_mut() {
            self.redact_system(system);
        }
        for message in &mut input.messages {
            self.redact_input_message(message);
        }
    }

    /// Redacts a [`ResolvedInput`] in place.
    pub fn redact_resolved_input(&self, input: &mut ResolvedInput) {
        if let Some(system) = input.system.as_mut() {
            self.redact_system(system);
        }
        for message in &mut input.messages {
            self.redact_resolved_input_message(message);
        }
    }

    /// Redacts a [`StoredInput`] in place.
    pub fn redact_stored_input(&self, input: &mut StoredInput) {
        if let Some(system) = input.system.as_mut() {
            self.redact_system(system);
        }
        for message in &mut input.messages {
            self.redact_stored_input_message(message);
        }
    }

    fn redact_system(&self, system: &mut crate::inference::types::System) {
        match system {
            crate::inference::types::System::Text(text) => {
                *text = self.redact(text).into_owned();
            }
            crate::inference::types::System::Template(arguments) => {
                self.redact_arguments(arguments);
            }
        }
    }

    fn redact_arguments(&self, arguments: &mut tensorzero_types::Arguments) {
        for (_, value) in &mut arguments.0 {
            self.redact_value(value);
        }
    }

    fn redact_input_message(&self, message: &mut InputMessage) {
        for content in &mut message.content {
            self.redact_input_content(content);
        }
    }

    fn redact_input_content(&self, content: &mut InputMessageContent) {
        use crate::inference::types::Text;
        match content {
            InputMessageContent::Text(Text { text, .. }) => {
                *text = self.redact(text).into_owned();
            }
            InputMessageContent::RawText(raw) => {
                raw.value = self.redact(&raw.value).into_owned();
            }
            InputMessageContent::ToolResult(result) => {
                result.result = self.redact(&result.result).into_owned();
            }
            InputMessageContent::ToolCall(wrapper) => {
                self.redact_tool_call_wrapper(wrapper);
            }
            InputMessageContent::Thought(thought) => {
                if let Some(text) = thought.text.as_mut() {
                    *text = self.redact(text).into_owned();
                }
            }
            InputMessageContent::Unknown(unknown) => {
                self.redact_value(&mut unknown.data);
            }
            InputMessageContent::Template(template) => {
                self.redact_arguments(&mut template.arguments);
            }
            InputMessageContent::File(_) => {}
        }
    }

    fn redact_tool_call(&self, tool_call: &mut tensorzero_types::ToolCall) {
        tool_call.arguments = self.redact(&tool_call.arguments).into_owned();
    }

    fn redact_tool_call_wrapper(&self, wrapper: &mut tensorzero_types::ToolCallWrapper) {
        match wrapper {
            tensorzero_types::ToolCallWrapper::ToolCall(tool_call) => {
                self.redact_tool_call(tool_call);
            }
            tensorzero_types::ToolCallWrapper::InferenceResponseToolCall(tool_call) => {
                tool_call.raw_name = self.redact(&tool_call.raw_name).into_owned();
                tool_call.raw_arguments = self.redact(&tool_call.raw_arguments).into_owned();
                if let Some(name) = tool_call.name.as_mut() {
                    *name = self.redact(name).into_owned();
                }
                if let Some(arguments) = tool_call.arguments.as_mut() {
                    self.redact_value(arguments);
                }
            }
        }
    }

    fn redact_resolved_input_message(&self, message: &mut ResolvedInputMessage) {
        for content in &mut message.content {
            self.redact_resolved_content(content);
        }
    }

    fn redact_resolved_content(&self, content: &mut ResolvedInputMessageContent) {
        use crate::inference::types::Text;
        match content {
            ResolvedInputMessageContent::Text(Text { text, .. }) => {
                *text = self.redact(text).into_owned();
            }
            ResolvedInputMessageContent::RawText(raw) => {
                raw.value = self.redact(&raw.value).into_owned();
            }
            ResolvedInputMessageContent::ToolResult(result) => {
                result.result = self.redact(&result.result).into_owned();
            }
            ResolvedInputMessageContent::ToolCall(tool_call) => {
                self.redact_tool_call(tool_call);
            }
            ResolvedInputMessageContent::Thought(thought) => {
                if let Some(text) = thought.text.as_mut() {
                    *text = self.redact(text).into_owned();
                }
            }
            ResolvedInputMessageContent::Unknown(unknown) => {
                self.redact_value(&mut unknown.data);
            }
            ResolvedInputMessageContent::Template(template) => {
                self.redact_arguments(&mut template.arguments);
            }
            ResolvedInputMessageContent::File(_) => {}
        }
    }

    fn redact_stored_input_message(&self, message: &mut StoredInputMessage) {
        for content in &mut message.content {
            self.redact_stored_content(content);
        }
    }

    fn redact_stored_content(&self, content: &mut StoredInputMessageContent) {
        use crate::inference::types::Text;
        match content {
            StoredInputMessageContent::Text(Text { text, .. }) => {
                *text = self.redact(text).into_owned();
            }
            StoredInputMessageContent::RawText(raw) => {
                raw.value = self.redact(&raw.value).into_owned();
            }
            StoredInputMessageContent::ToolResult(result) => {
                result.result = self.redact(&result.result).into_owned();
            }
            StoredInputMessageContent::ToolCall(tool_call) => {
                self.redact_tool_call(tool_call);
            }
            StoredInputMessageContent::Thought(thought) => {
                if let Some(text) = thought.text.as_mut() {
                    *text = self.redact(text).into_owned();
                }
            }
            StoredInputMessageContent::Unknown(unknown) => {
                self.redact_value(&mut unknown.data);
            }
            StoredInputMessageContent::Template(template) => {
                self.redact_arguments(&mut template.arguments);
            }
            StoredInputMessageContent::File(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Map;

    fn redactor(patterns: &[&str], target: PiiRedactionTarget) -> PiiRedactor {
        PiiRedactor::new(&PiiRedactionConfig {
            apply_to: target,
            patterns: patterns.iter().map(|s| s.to_string()).collect(),
        })
        .expect("failed to build redactor")
    }

    #[test]
    fn test_redacts_email() {
        let r = redactor(&["email"], PiiRedactionTarget::Storage);
        assert_eq!(
            r.redact("Contact me at user@example.com"),
            "Contact me at <REDACTED_EMAIL>"
        );
    }

    #[test]
    fn test_redacts_phone_and_ip() {
        let r = redactor(&["phone", "ip"], PiiRedactionTarget::Storage);
        assert_eq!(
            r.redact("Call +1 555-123-4567 from 192.168.1.1"),
            "Call <REDACTED_PHONE> from <REDACTED_IP>"
        );
    }

    #[test]
    fn test_redacts_input() {
        let r = redactor(&["email"], PiiRedactionTarget::Storage);
        let mut input = Input {
            system: Some(crate::inference::types::System::Text(
                "System email: sys@example.com".to_string(),
            )),
            messages: vec![InputMessage {
                role: crate::inference::types::Role::User,
                content: vec![InputMessageContent::Text(crate::inference::types::Text {
                    text: "My email is user@example.com".to_string(),
                })],
            }],
        };
        r.redact_input(&mut input);
        let system_text = match input.system.unwrap() {
            crate::inference::types::System::Text(t) => t,
            crate::inference::types::System::Template(_) => panic!("expected text system"),
        };
        assert_eq!(system_text, "System email: <REDACTED_EMAIL>");
    }

    #[test]
    fn test_redacts_tool_result() {
        let r = redactor(&["email"], PiiRedactionTarget::Storage);
        let mut input = Input {
            system: None,
            messages: vec![InputMessage {
                role: crate::inference::types::Role::User,
                content: vec![InputMessageContent::ToolResult(
                    tensorzero_types::ToolResult {
                        name: "lookup".to_string(),
                        result: "Found user@example.com".to_string(),
                        id: "1".to_string(),
                    },
                )],
            }],
        };
        r.redact_input(&mut input);
        match &input.messages[0].content[0] {
            InputMessageContent::ToolResult(result) => {
                assert_eq!(result.result, "Found <REDACTED_EMAIL>");
            }
            _ => panic!("expected tool result"),
        }
    }

    #[test]
    fn test_redacts_template_arguments() {
        let r = redactor(&["email"], PiiRedactionTarget::Storage);
        let mut arguments = Map::new();
        arguments.insert(
            "user_email".to_string(),
            Value::String("user@example.com".to_string()),
        );
        arguments.insert(
            "nested".to_string(),
            Value::Array(vec![Value::String("nested@example.com".to_string())]),
        );
        let mut input = Input {
            system: Some(crate::inference::types::System::Template(
                tensorzero_types::Arguments(arguments),
            )),
            messages: vec![],
        };
        r.redact_input(&mut input);
        match input.system.unwrap() {
            crate::inference::types::System::Template(args) => {
                assert_eq!(
                    args.0.get("user_email"),
                    Some(&Value::String("<REDACTED_EMAIL>".to_string()))
                );
                assert_eq!(
                    args.0.get("nested"),
                    Some(&Value::Array(vec![Value::String(
                        "<REDACTED_EMAIL>".to_string()
                    )]))
                );
            }
            crate::inference::types::System::Text(_) => panic!("expected template system"),
        }
    }

    #[test]
    fn test_redacts_github_token() {
        let r = redactor(&["github_token"], PiiRedactionTarget::Storage);
        assert_eq!(
            r.redact("Token: ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
            "Token: <REDACTED_GITHUB_TOKEN>"
        );
        assert_eq!(
            r.redact("Fine-grained: github_pat_11AAAAAAAAAAAAAAAAAAAAAAAAAA_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            "Fine-grained: <REDACTED_GITHUB_TOKEN>"
        );
    }

    #[test]
    fn test_redacts_aws_keys() {
        let r = redactor(
            &["aws_access_key_id", "aws_secret_key"],
            PiiRedactionTarget::Storage,
        );
        assert_eq!(
            r.redact("AKIAIOSFODNN7EXAMPLE"),
            "<REDACTED_AWS_ACCESS_KEY_ID>"
        );
        assert_eq!(
            r.redact("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
            "<REDACTED_AWS_SECRET_KEY>"
        );
    }

    #[test]
    fn test_redacts_password_and_secret() {
        let r = redactor(&["password", "secret"], PiiRedactionTarget::Storage);
        assert_eq!(r.redact("password: SuperSecret123!"), "<REDACTED_PASSWORD>");
        assert_eq!(r.redact("api-key=abc123xyz789"), "<REDACTED_SECRET>");
    }

    #[test]
    fn test_redacts_bearer_token() {
        let r = redactor(&["bearer_token"], PiiRedactionTarget::Storage);
        assert_eq!(
            r.redact("Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
            "Authorization: <REDACTED_BEARER_TOKEN>"
        );
    }

    #[test]
    fn test_applies_to() {
        let storage = redactor(&[], PiiRedactionTarget::Storage);
        assert!(storage.applies_to(PiiRedactionTarget::Storage));
        assert!(!storage.applies_to(PiiRedactionTarget::Upstream));

        let upstream = redactor(&[], PiiRedactionTarget::Upstream);
        assert!(upstream.applies_to(PiiRedactionTarget::Upstream));
        assert!(!upstream.applies_to(PiiRedactionTarget::Storage));

        let both = redactor(&[], PiiRedactionTarget::Both);
        assert!(both.applies_to(PiiRedactionTarget::Storage));
        assert!(both.applies_to(PiiRedactionTarget::Upstream));
    }
}
