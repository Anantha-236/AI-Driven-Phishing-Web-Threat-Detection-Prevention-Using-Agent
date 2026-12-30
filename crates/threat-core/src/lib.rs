use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

const REQUEST_TYPES: &[&str] = &[
    "main_frame",
    "sub_frame",
    "stylesheet",
    "script",
    "image",
    "font",
    "object",
    "xmlhttprequest",
    "ping",
    "csp_report",
    "media",
    "websocket",
    "webtransport",
    "webbundle",
    "other",
];
pub const FLAT_FEATURE_NAMES: [&str; 14] = [
    "event_count",
    "form_count",
    "input_count",
    "password_count",
    "otp_count",
    "interaction_count",
    "mutation_count",
    "request_count",
    "same_origin_requests",
    "cross_origin_requests",
    "navigation_count",
    "redirect_count",
    "destination_count",
    "unknown_document_count",
];
const RELATION_NAMES: [&str; 8] = [
    "sensitive_cross_target",
    "target_changed_after_interaction",
    "request_near_interaction",
    "cross_request_near_interaction",
    "password_then_otp",
    "dynamic_sensitive_field",
    "submission_target_mismatch",
    "frame_origin_mismatch",
];

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    bytes_to_hex(&Sha256::digest(bytes))
}

pub fn canonical_origin(value: &str) -> Result<String, &'static str> {
    if value.is_empty()
        || value.chars().any(char::is_whitespace)
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
    {
        return Err("invalid origin syntax");
    }
    let parsed = Url::parse(value).map_err(|_| "invalid origin url")?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("expected http(s) origin without userinfo, path, query, or fragment");
    }
    let host = parsed.host_str().ok_or("missing host")?;
    if host.contains('%') {
        return Err("IPv6 zone identifiers are not browser origins");
    }
    let host = if host.starts_with('[') && host.ends_with(']') {
        let address: Ipv6Addr = host[1..host.len() - 1]
            .parse()
            .map_err(|_| "invalid ipv6")?;
        format!("[{address}]")
    } else if host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        let trimmed = host.strip_suffix('.').unwrap_or(host);
        let last = trimmed.rsplit('.').next().unwrap_or_default();
        let numeric = !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit());
        let hexadecimal = last
            .strip_prefix("0x")
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()));
        if numeric || hexadecimal {
            host.parse::<Ipv4Addr>()
                .map_err(|_| "invalid ipv4")?
                .to_string()
        } else {
            host.to_owned()
        }
    } else {
        return Err("invalid host character");
    };
    let scheme = parsed.scheme();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let canonical = match parsed.port() {
        Some(port) if port != default_port => format!("{scheme}://{host}:{port}"),
        _ => format!("{scheme}://{host}"),
    };
    if value != canonical {
        return Err("origin must be canonical");
    }
    Ok(canonical)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SensitiveType {
    Password,
    Otp,
    Card,
    Cvv,
    Email,
    Phone,
    Username,
    Id,
    Recovery,
    OtherSensitive,
    NonSensitive,
    Unknown,
}

impl SensitiveType {
    fn is_sensitive(self) -> bool {
        !matches!(self, Self::Unknown | Self::NonSensitive)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PagePurpose {
    Login,
    Signup,
    Payment,
    Recovery,
    IdentityVerification,
    Informational,
    Download,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EventType {
    DocumentStarted,
    FieldDiscovered,
    SensitiveInteraction,
    DomMutation,
    FormTargetObserved,
    RequestObserved,
    NavigationCommitted,
    RedirectObserved,
    HistoryUpdated,
    DocumentEnded,
    FormDiscovered,
    FormTargetChanged,
    FormSubmissionAttempt,
    SubmissionPrevented,
    SubmissionConfirmed,
    NavigationStarted,
    FrameCreated,
    FrameNavigated,
    PageContextObserved,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanitizedEvent {
    pub schema_version: String,
    #[serde(default = "observed")]
    pub evidence_status: String,
    #[serde(default = "analysis_version")]
    pub analysis_version: String,
    #[serde(default = "pending")]
    pub model_version: String,
    #[serde(default = "policy_version")]
    pub policy_version: String,
    pub session_id: String,
    pub tab_id: u64,
    pub document_id: Option<String>,
    pub frame_id: u64,
    pub parent_frame_id: Option<i64>,
    pub event_seq: u64,
    pub event_type: EventType,
    pub page_purpose: Option<PagePurpose>,
    pub purpose_source: Option<String>,
    pub sensitive_type: Option<SensitiveType>,
    pub field_id: Option<String>,
    pub form_id: Option<String>,
    pub frame_origin: Option<String>,
    pub target_origin: Option<String>,
    pub destination_origin: Option<String>,
    pub initiator_origin: Option<String>,
    pub request_type: Option<String>,
    pub interaction_type: Option<String>,
    pub trust: String,
    pub timestamp_ms: u64,
    pub received_ms: u64,
    pub confidence: f64,
}

fn observed() -> String {
    "OBSERVED".into()
}
fn analysis_version() -> String {
    "event-analysis-1".into()
}
fn pending() -> String {
    "pending".into()
}
fn policy_version() -> String {
    "evidence-policy-1".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRequest {
    pub events: Vec<SanitizedEvent>,
    #[serde(default)]
    pub incomplete: bool,
}

impl AgentRequest {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.events.is_empty() || self.events.len() > 2000 {
            return Err("invalid event count");
        }
        let first = &self.events[0];
        let mut top_documents = HashSet::new();
        let mut previous_seq = 0;
        for event in &self.events {
            if event.schema_version != "1.1.0" && event.schema_version != "1.2.0" {
                return Err("invalid schema version");
            }
            if event.evidence_status != "OBSERVED"
                || event.analysis_version != "event-analysis-1"
                || event.model_version != "pending"
                || event.policy_version != "evidence-policy-1"
                || event.trust != "ISOLATED_CONTENT_SCRIPT"
                    && event.trust != "WEBREQUEST_METADATA"
                    && event.trust != "WEBNAVIGATION_METADATA"
            {
                return Err("invalid event provenance");
            }
            if event.session_id.len() != 36
                || !event.session_id.bytes().enumerate().all(|(i, b)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        b == b'-'
                    } else {
                        b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                    }
                })
            {
                return Err("invalid session id");
            }
            if event.session_id != first.session_id || event.tab_id != first.tab_id {
                return Err("mixed event stream");
            }
            if event.event_seq <= previous_seq {
                return Err("unordered event sequence");
            }
            previous_seq = event.event_seq;
            if event.frame_id == 0
                && let Some(document_id) = &event.document_id
            {
                top_documents.insert(document_id);
            }
            if let Some(id) = &event.document_id
                && !(is_lower_uuid(id) || is_hex_document_id(id))
            {
                return Err("invalid document id");
            }
            if let Some(id) = &event.field_id
                && !is_prefixed_id(id, "e-")
            {
                return Err("invalid field id");
            }
            if let Some(id) = &event.form_id
                && !is_prefixed_id(id, "f-")
            {
                return Err("invalid form id");
            }
            for origin in [
                &event.frame_origin,
                &event.target_origin,
                &event.destination_origin,
                &event.initiator_origin,
            ]
            .into_iter()
            .flatten()
            {
                if origin.is_empty() || canonical_origin(origin).as_deref() != Ok(origin.as_str()) {
                    return Err("invalid origin");
                }
            }
            if event
                .request_type
                .as_deref()
                .is_some_and(|value| !REQUEST_TYPES.contains(&value))
            {
                return Err("invalid request type");
            }
            if event
                .interaction_type
                .as_deref()
                .is_some_and(|value| !["focus", "input", "submit"].contains(&value))
            {
                return Err("invalid interaction type");
            }
            if !event.confidence.is_finite() || !(0.0..=1.0).contains(&event.confidence) {
                return Err("invalid confidence");
            }
            if event.event_type == EventType::PageContextObserved {
                if event.page_purpose.is_none() || event.purpose_source.is_none() {
                    return Err("missing page purpose");
                }
                if (event.page_purpose == Some(PagePurpose::Unknown))
                    != (event.purpose_source.as_deref() == Some("UNKNOWN"))
                {
                    return Err("inconsistent purpose provenance");
                }
            } else if event.page_purpose.is_some() || event.purpose_source.is_some() {
                return Err("purpose only allowed on context observation");
            }
            if event
                .purpose_source
                .as_deref()
                .is_some_and(|s| s != "UNKNOWN" && s != "STATIC_SEMANTICS")
            {
                return Err("invalid purpose source");
            }
        }
        if top_documents.len() != 1 {
            return Err("expected one current top document");
        }
        Ok(())
    }
}

fn is_lower_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

fn is_hex_document_id(s: &str) -> bool {
    (s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())) || is_hex_uuid(s)
}

fn is_hex_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn is_prefixed_id(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix).is_some_and(|rest| {
        (1..=8).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_digit())
    })
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub policy_id: String,
    pub ml_escalation_threshold: f64,
    pub near_interaction_window_ms: u64,
    pub services: Vec<ServicePolicy>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePolicy {
    pub service_id: String,
    pub service_name: String,
    pub category: String,
    pub login_origins: Vec<String>,
    pub parent_domains: Vec<String>,
    pub brand_token: String,
    pub declared_behavior: serde_json::Value,
}

impl PolicyConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.policy_id != "evidence-policy-1"
            || !self.ml_escalation_threshold.is_finite()
            || !(0.0..=1.0).contains(&self.ml_escalation_threshold)
            || self.near_interaction_window_ms > 60_000
            || self.services.is_empty()
        {
            return Err("invalid policy");
        }
        let mut ids = HashSet::new();
        for service in &self.services {
            if service.service_id.is_empty() || !ids.insert(&service.service_id) {
                return Err("invalid service id");
            }
            if service.parent_domains.is_empty()
                || service
                    .parent_domains
                    .iter()
                    .any(|domain| domain.is_empty() || domain.bytes().any(|b| !b.is_ascii()))
                || service
                    .login_origins
                    .iter()
                    .any(|origin| canonical_origin(origin).as_deref() != Ok(origin.as_str()))
            {
                return Err("invalid service domains");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelArtifact {
    pub model_id: String,
    pub feature_version: String,
    pub representation: String,
    pub provenance: String,
    pub calibrated: bool,
    pub autonomous_blocking: bool,
    #[serde(default)]
    pub dataset_sha256: Option<String>,
    #[serde(default)]
    pub parity_cases: Vec<serde_json::Value>,
    pub mean: Vec<f64>,
    pub scale: Vec<f64>,
    pub coefficients: Vec<f64>,
    pub intercept: f64,
}

#[derive(Debug, Clone)]
pub struct LoadedModel {
    pub model: ModelArtifact,
    pub sha256: String,
}

impl LoadedModel {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, &'static str> {
        let model: ModelArtifact = serde_json::from_slice(raw).map_err(|_| "invalid model json")?;
        let size = match model.representation.as_str() {
            "flat" => 14,
            "relationship" => 22,
            _ => return Err("unsupported representation"),
        };
        if model.model_id != "controlled-event-lr-1"
            || model.feature_version != "event-features-1"
            || model.provenance != "CONTROLLED"
            || model.calibrated
            || model.autonomous_blocking
            || model.mean.len() != size
            || model.scale.len() != size
            || model.coefficients.len() != size
            || !model.intercept.is_finite()
            || model.mean.iter().any(|v| !v.is_finite())
            || model.scale.iter().any(|v| !v.is_finite() || *v <= 0.0)
            || model.coefficients.iter().any(|v| !v.is_finite())
        {
            return Err("invalid model shape or values");
        }
        Ok(Self {
            model,
            sha256: sha256_hex(raw),
        })
    }

    pub fn score(&self, features: &[f64]) -> Result<(f64, Vec<f64>), &'static str> {
        let model = &self.model;
        if features.len() != model.mean.len() {
            return Err("invalid feature count");
        }
        let contributions: Vec<f64> = features
            .iter()
            .zip(&model.mean)
            .zip(&model.scale)
            .zip(&model.coefficients)
            .map(|(((value, mean), scale), coefficient)| (value - mean) / scale * coefficient)
            .collect();
        let logit = model.intercept + contributions.iter().sum::<f64>();
        if !logit.is_finite() {
            return Err("invalid model output");
        }
        let score = if logit >= 0.0 {
            1.0 / (1.0 + (-logit).exp())
        } else {
            logit.exp() / (1.0 + logit.exp())
        };
        Ok((score, contributions))
    }
}

#[derive(Debug, Clone)]
pub struct EventFeatures {
    pub flat: Vec<f64>,
    pub relationships: Vec<f64>,
    pub evidence: Vec<serde_json::Value>,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct Scope {
    session: String,
    tab: u64,
    document: String,
    frame: u64,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct FormKey {
    scope: Scope,
    form: String,
}

fn add_relation(
    index: usize,
    records: &[&SanitizedEvent],
    inferred: bool,
    counts: &mut [u64; 8],
    evidence: &mut Vec<serde_json::Value>,
) {
    counts[index] += 1;
    let mut sequences = Vec::new();
    for event in records {
        if !sequences.contains(&event.event_seq) {
            sequences.push(event.event_seq);
        }
    }
    evidence.push(serde_json::json!({
        "code": RELATION_NAMES[index],
        "evidence_status": if inferred { "INFERRED" } else { "OBSERVED" },
        "event_seqs": sequences
    }));
}

pub fn event_features(events: &[SanitizedEvent], policy: &PolicyConfig) -> EventFeatures {
    let mut flat = [0_u64; 14];
    let mut relations = [0_u64; 8];
    let mut fields: HashMap<(Scope, String), Option<SensitiveType>> = HashMap::new();
    let mut targets: HashMap<FormKey, &SanitizedEvent> = HashMap::new();
    let mut interactions: HashMap<FormKey, &SanitizedEvent> = HashMap::new();
    let mut scoped_interactions: HashMap<Scope, &SanitizedEvent> = HashMap::new();
    let mut passwords: HashMap<Scope, &SanitizedEvent> = HashMap::new();
    let mut mutations: HashMap<Scope, &SanitizedEvent> = HashMap::new();
    let mut top_origins: HashMap<(String, u64), String> = HashMap::new();
    let mut sensitive_fields: HashMap<FormKey, &SanitizedEvent> = HashMap::new();
    let mut forms: HashSet<FormKey> = HashSet::new();
    let mut destinations: HashSet<String> = HashSet::new();
    let mut evidence = Vec::new();

    for event in events {
        flat[0] += 1;
        if event.document_id.is_none() {
            flat[13] += 1;
        }
        let unknown_document = format!("unknown-{}", event.event_seq);
        let scope = Scope {
            session: event.session_id.clone(),
            tab: event.tab_id,
            document: event.document_id.clone().unwrap_or(unknown_document),
            frame: event.frame_id,
        };
        let form = event.form_id.as_ref().map(|form| FormKey {
            scope: scope.clone(),
            form: form.clone(),
        });
        if let Some(form) = &form {
            forms.insert(form.clone());
        }
        for origin in [&event.target_origin, &event.destination_origin]
            .into_iter()
            .flatten()
        {
            destinations.insert(origin.clone());
        }
        if event.frame_id == 0
            && let Some(origin) = event.frame_origin.as_deref()
        {
            top_origins.insert((event.session_id.clone(), event.tab_id), origin.to_owned());
        }
        let sensitive = event
            .sensitive_type
            .is_some_and(SensitiveType::is_sensitive);
        match event.event_type {
            EventType::FieldDiscovered => {
                if let Some(field) = event.field_id.as_deref() {
                    fields.insert((scope.clone(), field.to_owned()), event.sensitive_type);
                }
                if let Some(form) = form.clone()
                    && sensitive
                {
                    sensitive_fields.insert(form, event);
                }
                if sensitive && let Some(prior) = mutations.get(&scope) {
                    add_relation(5, &[prior, event], false, &mut relations, &mut evidence);
                }
                if sensitive
                    && event.frame_id != 0
                    && let (Some(frame_origin), Some(top_origin)) = (
                        event.frame_origin.as_deref(),
                        top_origins.get(&(event.session_id.clone(), event.tab_id)),
                    )
                    && frame_origin != top_origin
                {
                    add_relation(7, &[event], false, &mut relations, &mut evidence);
                }
            }
            EventType::DomMutation => {
                flat[6] += 1;
                mutations.insert(scope.clone(), event);
            }
            EventType::SensitiveInteraction => {
                flat[5] += 1;
                scoped_interactions.insert(scope.clone(), event);
                if let Some(form) = form.clone() {
                    interactions.insert(form, event);
                }
                if event.sensitive_type == Some(SensitiveType::Otp)
                    && let Some(prior) = passwords.get(&scope)
                {
                    add_relation(4, &[prior, event], false, &mut relations, &mut evidence);
                }
                if event.sensitive_type == Some(SensitiveType::Password) {
                    passwords.insert(scope.clone(), event);
                }
            }
            EventType::FormTargetObserved | EventType::FormSubmissionAttempt => {
                if let Some(form) = form {
                    if let Some(prior) = targets.get(&form)
                        && prior.target_origin.is_some()
                        && event.target_origin.is_some()
                        && prior.target_origin != event.target_origin
                    {
                        if let Some(interacted) = interactions.get(&form)
                            && interacted.event_seq > prior.event_seq
                            && event.timestamp_ms >= interacted.timestamp_ms
                        {
                            add_relation(
                                1,
                                &[prior, interacted, event],
                                false,
                                &mut relations,
                                &mut evidence,
                            );
                        }
                        if event.event_type == EventType::FormSubmissionAttempt {
                            add_relation(6, &[prior, event], false, &mut relations, &mut evidence);
                        }
                    }
                    targets.insert(form, event);
                }
            }
            EventType::RequestObserved => {
                flat[7] += 1;
                if let (Some(initiator), Some(destination)) = (
                    event.initiator_origin.as_deref(),
                    event.destination_origin.as_deref(),
                ) {
                    flat[if initiator == destination { 8 } else { 9 }] += 1;
                }
                if let Some(interaction) = scoped_interactions.get(&scope)
                    && event.timestamp_ms >= interaction.timestamp_ms
                    && event.timestamp_ms - interaction.timestamp_ms
                        <= policy.near_interaction_window_ms
                {
                    add_relation(
                        2,
                        &[interaction, event],
                        true,
                        &mut relations,
                        &mut evidence,
                    );
                    if event.initiator_origin.is_some()
                        && event.destination_origin.is_some()
                        && event.initiator_origin != event.destination_origin
                    {
                        add_relation(
                            3,
                            &[interaction, event],
                            true,
                            &mut relations,
                            &mut evidence,
                        );
                    }
                }
            }
            EventType::NavigationCommitted => flat[10] += 1,
            EventType::RedirectObserved => flat[11] += 1,
            _ => {}
        }
    }
    for (form, field) in sensitive_fields {
        if let Some(target) = targets.get(&form)
            && let (Some(target_origin), Some(frame_origin)) = (
                target.target_origin.as_deref(),
                target.frame_origin.as_deref(),
            )
            && target_origin != frame_origin
        {
            add_relation(0, &[field, target], false, &mut relations, &mut evidence);
        }
    }
    flat[1] = forms.len() as u64;
    flat[2] = fields.len() as u64;
    flat[3] = fields
        .values()
        .filter(|v| **v == Some(SensitiveType::Password))
        .count() as u64;
    flat[4] = fields
        .values()
        .filter(|v| **v == Some(SensitiveType::Otp))
        .count() as u64;
    flat[12] = destinations.len() as u64;
    let flat_values = flat.map(|v| v as f64);
    let mut relationship_values = flat_values.to_vec();
    relationship_values.extend(relations.map(|v| v as f64));
    EventFeatures {
        flat: flat_values.to_vec(),
        relationships: relationship_values,
        evidence,
    }
}

pub fn agent_identity(origin: Option<&str>, policy: &PolicyConfig) -> serde_json::Value {
    if let Some(service) = policy.services.iter().find(|service| {
        service
            .login_origins
            .iter()
            .any(|known| known == origin.unwrap_or_default())
    }) {
        return serde_json::json!({ "status": "KNOWN_LOGIN_ORIGIN", "service": service.service_id });
    }
    let host = origin
        .and_then(|value| Url::parse(value).ok())
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_default()
        .to_ascii_lowercase();
    for service in &policy.services {
        let within_parent = service.parent_domains.iter().any(|parent| {
            host == *parent
                || host
                    .strip_suffix(parent)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        });
        if within_parent {
            continue;
        }
        let brand = service.brand_token.to_ascii_lowercase();
        if !brand.is_empty() && host.split(['.', '-']).any(|label| label == brand) {
            return serde_json::json!({
                "status": "POSSIBLE_IMPERSONATION",
                "service": service.service_id
            });
        }
    }
    serde_json::json!({ "status": "UNKNOWN", "service": serde_json::Value::Null })
}

pub fn run_ml_agent(
    request: &AgentRequest,
    model: &LoadedModel,
    policy: &PolicyConfig,
) -> Result<serde_json::Value, &'static str> {
    request.validate()?;
    let features = event_features(&request.events, policy);
    let vector = if model.model.representation == "flat" {
        &features.flat
    } else {
        &features.relationships
    };
    let (score, contributions) = model.score(vector)?;
    let top = request
        .events
        .iter()
        .rev()
        .find(|event| event.frame_id == 0 && event.frame_origin.is_some())
        .ok_or("no observable top origin")?;
    let identity = agent_identity(top.frame_origin.as_deref(), policy);
    let mut form_map: HashMap<(String, u64, String), serde_json::Value> = HashMap::new();
    for event in &request.events {
        let (Some(form_id), Some(document_id)) = (&event.form_id, &event.document_id) else {
            continue;
        };
        let key = (document_id.clone(), event.frame_id, form_id.clone());
        let form = form_map.entry(key).or_insert_with(|| {
            serde_json::json!({
                "document_id": document_id,
                "frame_id": event.frame_id,
                "form_id": form_id,
                "page_origin": event.frame_origin,
                "target_origin": null,
                "status": "UNKNOWN",
                "sensitive_types": [],
                "event_seq": event.event_seq
            })
        });
        if event.event_type == EventType::FieldDiscovered
            && let Some(sensitive) = event.sensitive_type
            && sensitive.is_sensitive()
        {
            let values = form["sensitive_types"]
                .as_array_mut()
                .ok_or("invalid form state")?;
            if !values
                .contains(&serde_json::to_value(sensitive).map_err(|_| "serialization failed")?)
            {
                values.push(serde_json::to_value(sensitive).map_err(|_| "serialization failed")?);
            }
        }
        if matches!(
            event.event_type,
            EventType::FormTargetObserved | EventType::FormSubmissionAttempt
        ) {
            form["target_origin"] =
                serde_json::to_value(&event.target_origin).map_err(|_| "serialization failed")?;
            form["event_seq"] = serde_json::json!(event.event_seq);
            let status = match (&event.target_origin, &event.frame_origin) {
                (None, _) => "UNKNOWN",
                (Some(target), Some(page))
                    if page.starts_with("https:") && target.starts_with("http:") =>
                {
                    "HTTPS_DOWNGRADE"
                }
                (Some(target), Some(page)) if target == page => "SAME_ORIGIN",
                (Some(target), _)
                    if agent_identity(Some(target), policy)["status"] == "KNOWN_LOGIN_ORIGIN" =>
                {
                    "KNOWN_LOGIN_ORIGIN"
                }
                (Some(_), _) => "UNVERIFIED_CROSS_ORIGIN",
            };
            form["status"] = serde_json::json!(status);
        }
    }
    let forms: Vec<serde_json::Value> = form_map.into_values().take(200).collect();
    let mut reasons = Vec::new();
    let changed = features
        .evidence
        .iter()
        .any(|e| e["code"] == "target_changed_after_interaction")
        && features
            .evidence
            .iter()
            .any(|e| e["code"] == "sensitive_cross_target");
    if changed {
        reasons.push("DESTINATION_CHANGED");
    }
    if identity["status"] == "POSSIBLE_IMPERSONATION"
        && forms.iter().any(|form| {
            form["sensitive_types"]
                .as_array()
                .is_some_and(|v| !v.is_empty())
        })
    {
        reasons.push("POSSIBLE_IMPERSONATION");
    }
    if forms.iter().any(|form| {
        form["status"] == "HTTPS_DOWNGRADE"
            && form["sensitive_types"]
                .as_array()
                .is_some_and(|v| !v.is_empty())
    }) {
        reasons.push("HTTPS_DOWNGRADE");
    }
    let concerning = !reasons.is_empty();
    let has_relation = |name: &str| features.evidence.iter().any(|event| event["code"] == name);
    let corroborated = changed
        && [
            "password_then_otp",
            "cross_request_near_interaction",
            "submission_target_mismatch",
        ]
        .iter()
        .any(|name| has_relation(name));
    let escalated = concerning && score >= policy.ml_escalation_threshold && !request.incomplete;
    if escalated {
        reasons.push("ML_ESCALATED_CONFIRMATION");
    }
    if reasons.is_empty() {
        reasons.push(if request.incomplete {
            "INSUFFICIENT_EVIDENCE"
        } else {
            "NO_ELEVATED_PATTERN"
        });
    }
    let last = request.events.last().ok_or("missing events")?;
    let outcome_event = request.events.iter().rev().find(|event| {
        matches!(
            event.event_type,
            EventType::SubmissionPrevented | EventType::SubmissionConfirmed
        )
    });
    let mut unknowns = vec![
        "VALUE_TRANSMISSION_UNKNOWN",
        "SERVER_BEHAVIOR_NOT_OBSERVABLE",
        "IDENTITY_UNKNOWN",
        "MODEL_UNCALIBRATED",
        "PROGRAMMATIC_SUBMISSION_NOT_COVERED",
    ];
    if request.incomplete {
        unknowns.push("COLLECTION_INCOMPLETE");
    }
    let mut destinations = Vec::new();
    for event in &request.events {
        for origin in [&event.target_origin, &event.destination_origin]
            .into_iter()
            .flatten()
        {
            if !destinations.contains(origin) {
                destinations.push(origin.clone());
            }
        }
    }
    let requested_types: Vec<SensitiveType> = {
        let mut seen = HashSet::new();
        request
            .events
            .iter()
            .filter_map(|event| {
                if event.event_type == EventType::FieldDiscovered
                    && let Some(value) = event.sensitive_type
                    && value.is_sensitive()
                    && seen.insert(value as u8)
                {
                    Some(value)
                } else {
                    None
                }
            })
            .collect()
    };
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock error")?
        .as_millis() as u64;
    Ok(serde_json::json!({
        "schema_version": "event-report-1",
        "analysis_version": "event-analysis-1",
        "policy_version": policy.policy_id,
        "session_id": last.session_id,
        "tab_id": last.tab_id,
        "document_id": top.document_id,
        "event_seq": last.event_seq,
        "timestamp_ms": timestamp_ms,
        "page_origin": top.frame_origin,
        "destinations": destinations.into_iter().take(100).collect::<Vec<_>>(),
        "threatLevel": if concerning { "suspicious" } else { "insufficient_evidence" },
        "risk": if corroborated || escalated { "HIGH" } else if concerning { "MEDIUM" } else if request.incomplete { "UNKNOWN" } else { "LOW" },
        "confidence": if request.incomplete { "LOW" } else { "MEDIUM" },
        "confidence_kind": "uncalibrated_evidence_coverage",
        "action": if corroborated || escalated { "CONFIRM" } else if concerning { "WARN" } else { "ALLOW" },
        "outcome": if outcome_event.is_some_and(|e| e.event_type == EventType::SubmissionPrevented) { "SUBMIT_EVENT_CANCELLED" } else if outcome_event.is_some() { "USER_CONFIRMED" } else { "DECISION_ONLY" },
        "requestedDataTypes": requested_types,
        "evidence": features.evidence,
        "model_id": model.model.model_id,
        "model_sha256": model.sha256,
        "model_score": score,
        "model_provenance": "CONTROLLED",
        "unknowns": unknowns,
        "flat_parameters": features.flat,
        "relationship_parameters": features.relationships,
        "analysis_latency_ms": 0.0,
        "identity": identity,
        "form_destinations": forms,
        "decision_source": "BACKEND_ML_AGENT",
        "agent_version": "backend-ml-agent-1",
        "decision_reasons": reasons,
        "model_contributions": contributions,
        "context_feature_version": null,
        "contextual_parameters": [],
        "purpose": null,
        "positive_evidence": [],
        "contradictions": [],
        "evidence_completeness": null,
        "model_calibrated": false,
        "agent_roundtrip_ms": null
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_origin_rejects_noncanonical_hosts_and_paths() {
        for origin in [
            "https://example.test/",
            "https://EXAMPLE.test",
            "https://example.test:443",
            "https://127.1",
            "https://2130706433",
            "https://0177.0.0.1",
            "https://0x7f.0.0.1",
            "https://example.test/path",
            "https://user:pw@example.test",
            "https://foo_bar.example",
        ] {
            assert!(canonical_origin(origin).is_err(), "{origin}");
        }
        for origin in [
            "https://example.test",
            "http://localhost:41731",
            "http://127.0.0.1:8000",
            "https://[::1]:8443",
        ] {
            assert_eq!(canonical_origin(origin).as_deref(), Ok(origin));
        }
    }

    #[test]
    fn service_identity_uses_label_boundaries_for_registered_domains() {
        let policy: PolicyConfig =
            serde_json::from_str(include_str!("../../../config/policy.json")).unwrap();
        assert_eq!(
            agent_identity(Some("https://accounts.google.com"), &policy)["status"],
            "KNOWN_LOGIN_ORIGIN"
        );
        assert_eq!(
            agent_identity(Some("https://fakegoogle.test"), &policy)["status"],
            "UNKNOWN"
        );
        assert_eq!(
            agent_identity(Some("https://notgoogle.com"), &policy)["status"],
            "UNKNOWN"
        );
        assert_eq!(
            agent_identity(Some("https://google-login.evil.test"), &policy)["status"],
            "POSSIBLE_IMPERSONATION"
        );
        assert_eq!(
            agent_identity(Some("https://google.com"), &policy)["status"],
            "UNKNOWN"
        );
        assert_eq!(
            agent_identity(Some("https://evil.google.com"), &policy)["status"],
            "UNKNOWN"
        );
    }

    #[test]
    fn model_loads_and_scores_controlled_artifact() {
        let raw = include_bytes!("../../../browser-extension/assets/event-model.json");
        let model = LoadedModel::from_bytes(raw).unwrap();
        assert_eq!(model.model.parity_cases.len(), 24);
        for (index, case) in model.model.parity_cases.iter().enumerate() {
            let features: Vec<f64> = serde_json::from_value(case["features"].clone()).unwrap();
            let expected: f64 = serde_json::from_value(case["score"].clone()).unwrap();
            let (score, _) = model.score(&features).unwrap();
            assert!(
                (score - expected).abs() < 1e-12,
                "model parity case {index} differs"
            );
        }
    }

    #[test]
    fn rejects_unknown_event_fields_and_noncanonical_origins() {
        let raw = r#"{"schema_version":"1.1.0","session_id":"12345678-1234-1234-1234-123456789abc","tab_id":1,"document_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","frame_id":0,"parent_frame_id":-1,"event_seq":1,"event_type":"DOCUMENT_STARTED","frame_origin":"https://example.test","target_origin":null,"destination_origin":null,"initiator_origin":null,"sensitive_type":null,"field_id":null,"form_id":null,"request_type":null,"interaction_type":null,"page_purpose":null,"purpose_source":null,"trust":"ISOLATED_CONTENT_SCRIPT","timestamp_ms":1,"received_ms":2,"confidence":1.0}"#;
        assert!(serde_json::from_str::<SanitizedEvent>(raw).is_ok());
        assert!(
            serde_json::from_str::<SanitizedEvent>(&raw.replace(
                "\"confidence\":1.0",
                "\"confidence\":1.0,\"secret\":\"canary\""
            ))
            .is_err()
        );
        let parsed: SanitizedEvent = serde_json::from_str(raw).unwrap();
        assert!(
            AgentRequest {
                events: vec![parsed],
                incomplete: false
            }
            .validate()
            .is_ok()
        );
        let invalid_origin: SanitizedEvent =
            serde_json::from_str(&raw.replace("https://example.test", "https://example.test/path"))
                .unwrap();
        assert!(
            AgentRequest {
                events: vec![invalid_origin],
                incomplete: false
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn event_features_match_sanitized_event_contract() {
        let policy: PolicyConfig =
            serde_json::from_str(include_str!("../../../config/policy.json")).unwrap();
        let base = serde_json::json!({
            "schema_version": "1.1.0",
            "session_id": "12345678-1234-1234-1234-123456789abc",
            "tab_id": 1,
            "document_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "frame_id": 0,
            "parent_frame_id": -1,
            "page_purpose": null,
            "purpose_source": null,
            "sensitive_type": null,
            "field_id": null,
            "form_id": null,
            "frame_origin": "https://example.test",
            "target_origin": null,
            "destination_origin": null,
            "initiator_origin": null,
            "request_type": null,
            "interaction_type": null,
            "trust": "ISOLATED_CONTENT_SCRIPT",
            "confidence": 1.0
        });
        let event = |sequence, event_type, timestamp, extra: serde_json::Value| {
            let mut value = base.clone();
            value["event_seq"] = serde_json::json!(sequence);
            value["event_type"] = serde_json::json!(event_type);
            value["timestamp_ms"] = serde_json::json!(timestamp);
            value["received_ms"] = serde_json::json!(timestamp + 1);
            if let Some(fields) = extra.as_object() {
                for (key, field) in fields {
                    value[key] = field.clone();
                }
            }
            serde_json::from_value::<SanitizedEvent>(value).unwrap()
        };
        let events = vec![
            event(1, "DOCUMENT_STARTED", 1, serde_json::json!({})),
            event(
                2,
                "FIELD_DISCOVERED",
                2,
                serde_json::json!({
                    "sensitive_type": "PASSWORD",
                    "field_id": "e-1",
                    "form_id": "f-1"
                }),
            ),
            event(
                3,
                "FORM_TARGET_OBSERVED",
                3,
                serde_json::json!({
                    "form_id": "f-1",
                    "target_origin": "https://outside.test"
                }),
            ),
            event(
                4,
                "SENSITIVE_INTERACTION",
                100,
                serde_json::json!({
                    "sensitive_type": "PASSWORD",
                    "field_id": "e-1",
                    "form_id": "f-1",
                    "interaction_type": "input"
                }),
            ),
            event(
                5,
                "REQUEST_OBSERVED",
                200,
                serde_json::json!({
                    "initiator_origin": "https://example.test",
                    "destination_origin": "https://outside.test",
                    "request_type": "xmlhttprequest"
                }),
            ),
            event(6, "REDIRECT_OBSERVED", 300, serde_json::json!({})),
        ];
        let request = AgentRequest {
            events: events.clone(),
            incomplete: false,
        };
        request.validate().unwrap();
        let features = event_features(&events, &policy);
        assert_eq!(
            features.flat,
            vec![
                6.0, 1.0, 1.0, 1.0, 0.0, 1.0, 0.0, 1.0, 0.0, 1.0, 0.0, 1.0, 1.0, 0.0
            ]
        );
        assert_eq!(
            features.relationships[14..],
            [1.0, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0]
        );
    }
}
