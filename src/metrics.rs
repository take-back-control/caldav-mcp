// A failed registration is a duplicate metric name: a bug that should crash at
// startup.
#![allow(clippy::expect_used)]

//! Prometheus metrics, served on a separate internal listener so that the
//! public one never exposes them.
//!
//! Labels must have few values: never a user, calendar or event href, or token.
//! That keeps the number of series small and identities out of the metrics.

use std::time::Duration;

use axum::http::header;
use axum::response::IntoResponse;
use prometheus::{
    Encoder, HistogramVec, IntCounter, IntCounterVec, TextEncoder,
    register_histogram_vec_with_registry, register_int_counter_vec_with_registry,
};
use std::sync::LazyLock;

const TOOL_LATENCY_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

const INTROSPECT_LATENCY_BUCKETS: &[f64] = &[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0];

pub static TOOL_CALLS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec_with_registry!(
        "caldav_mcp_tool_calls_total",
        "Total MCP tool calls served. Labels: tool, outcome.",
        &["tool", "outcome"],
        prometheus::default_registry()
    )
    .expect("register tool_calls_total once")
});

pub static TOOL_LATENCY_SECONDS: LazyLock<HistogramVec> = LazyLock::new(|| {
    prometheus::register_histogram_vec_with_registry!(
        prometheus::HistogramOpts::new(
            "caldav_mcp_tool_latency_seconds",
            "Wall-clock latency of MCP tool calls, in seconds."
        )
        .buckets(TOOL_LATENCY_BUCKETS.to_vec()),
        &["tool"],
        prometheus::default_registry()
    )
    .expect("register tool_latency_seconds once")
});

pub static INTROSPECT_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec_with_registry!(
        "caldav_mcp_introspect_total",
        "Total Logto token validations. Labels: outcome (active|inactive|error).",
        &["outcome"],
        prometheus::default_registry()
    )
    .expect("register introspect_total once")
});

pub static INTROSPECT_LATENCY_SECONDS: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec_with_registry!(
        prometheus::HistogramOpts::new(
            "caldav_mcp_introspect_latency_seconds",
            "Logto token-validation latency, in seconds."
        )
        .buckets(INTROSPECT_LATENCY_BUCKETS.to_vec()),
        &["outcome"],
        prometheus::default_registry()
    )
    .expect("register introspect_latency_seconds once")
});

pub static INITIALIZE_REFUSALS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec_with_registry!(
        "caldav_mcp_initialize_refusals_total",
        "MCP initialize requests refused by the per-identity session limiter. \
         Labels: scope (bearer|subject|bucket_capacity).",
        &["scope"],
        prometheus::default_registry()
    )
    .expect("register initialize_refusals_total once")
});

/// Admitted `initialize` requests: the denominator the refusal counter needs.
///
/// This counts `initialize` requests **this server admitted**, which is not
/// the same as sessions rmcp went on to create. The limiter is the last gate
/// before the MCP router and the only one that can be observed here.
pub static INITIALIZE_ADMITTED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    prometheus::register_int_counter_with_registry!(
        "caldav_mcp_initialize_admitted_total",
        "MCP initialize requests admitted by the per-identity session limiter.",
        prometheus::default_registry()
    )
    .expect("register initialize_admitted_total once")
});

/// Register all metrics at startup, so that a duplicate name fails there and
/// not on the first request.
pub fn init() {
    LazyLock::force(&TOOL_CALLS_TOTAL);
    LazyLock::force(&TOOL_LATENCY_SECONDS);
    LazyLock::force(&INTROSPECT_TOTAL);
    LazyLock::force(&INTROSPECT_LATENCY_SECONDS);
    LazyLock::force(&INITIALIZE_REFUSALS_TOTAL);
    LazyLock::force(&INITIALIZE_ADMITTED_TOTAL);
}

/// Record a finished tool call.
pub fn record_tool_call(tool: &str, outcome: &str, elapsed: Duration) {
    TOOL_CALLS_TOTAL.with_label_values(&[tool, outcome]).inc();
    TOOL_LATENCY_SECONDS
        .with_label_values(&[tool])
        .observe(elapsed.as_secs_f64());
}

/// Record an `initialize` refused by the session limiter.
///
/// `tool_calls_total` cannot show this: the limiter runs before the MCP router.
pub fn record_initialize_refusal(scope: &str) {
    INITIALIZE_REFUSALS_TOTAL.with_label_values(&[scope]).inc();
}

/// Record an `initialize` the limiter admitted.
pub fn record_initialize_admitted() {
    INITIALIZE_ADMITTED_TOTAL.inc();
}

/// Record a finished token validation.
pub fn record_introspect(outcome: &str, elapsed: Duration) {
    INTROSPECT_TOTAL.with_label_values(&[outcome]).inc();
    INTROSPECT_LATENCY_SECONDS
        .with_label_values(&[outcome])
        .observe(elapsed.as_secs_f64());
}

/// `GET /metrics` in the Prometheus text format, on the internal listener only.
#[allow(clippy::unused_async)] // axum requires async handlers
pub async fn metrics_handler() -> impl IntoResponse {
    let encoder = TextEncoder::new();
    let metric_families = prometheus::gather();
    let mut buf = Vec::new();
    if let Err(e) = encoder.encode(&metric_families, &mut buf) {
        tracing::warn!(error = %e, "failed to encode metrics");
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "encode error\n".to_owned(),
        )
            .into_response();
    }
    let body = String::from_utf8(buf).unwrap_or_default();
    let mut response = body.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    response
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn init_is_idempotent() {
        init();
        init();
        init();
        // A second registration would panic.
    }

    #[test]
    fn record_tool_call_advances_counter() {
        init();
        TOOL_CALLS_TOTAL
            .with_label_values(&["__test_tool", "ok"])
            .reset();
        record_tool_call("__test_tool", "ok", Duration::from_millis(50));
        record_tool_call("__test_tool", "ok", Duration::from_millis(70));
        assert_eq!(
            TOOL_CALLS_TOTAL
                .with_label_values(&["__test_tool", "ok"])
                .get(),
            2
        );
    }

    #[test]
    fn metrics_text_output_includes_registered_families() {
        // `prometheus::gather()` only returns CounterVec/HistogramVec
        // families that have at least one labelled child — so observe
        // once to materialise them before asserting.
        init();
        record_tool_call("__families_test", "ok", Duration::from_millis(1));
        record_introspect("active", Duration::from_millis(1));
        let mfs = prometheus::gather();
        let names: Vec<_> = mfs
            .iter()
            .map(prometheus::proto::MetricFamily::get_name)
            .collect();
        assert!(names.contains(&"caldav_mcp_tool_calls_total"));
        assert!(names.contains(&"caldav_mcp_introspect_total"));
    }

    /// The refusal counter and the admitted counter are separate families, so
    /// a refusal can never be mistaken for an attempt. Sharing one would make
    /// the rate this pair exists to produce unreadable.
    #[test]
    fn admitted_and_refused_are_counted_separately() {
        init();
        INITIALIZE_REFUSALS_TOTAL
            .with_label_values(&["__test_scope"])
            .reset();
        let admitted_before = INITIALIZE_ADMITTED_TOTAL.get();

        record_initialize_admitted();
        record_initialize_admitted();
        INITIALIZE_REFUSALS_TOTAL
            .with_label_values(&["__test_scope"])
            .inc();

        assert_eq!(INITIALIZE_ADMITTED_TOTAL.get(), admitted_before + 2);
        assert_eq!(
            INITIALIZE_REFUSALS_TOTAL
                .with_label_values(&["__test_scope"])
                .get(),
            1
        );
    }
}
