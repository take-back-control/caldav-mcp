//! OpenTelemetry tracing layer, exported over OTLP/gRPC when
//! `OTEL_EXPORTER_OTLP_ENDPOINT` is set.
//!
//! Span attributes carry the same envelope fields as the audit log in
//! `audit.rs`: never event content, addresses or tokens.

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig as _;
use opentelemetry_sdk::{Resource, trace::SdkTracerProvider};
use tracing_opentelemetry::OpenTelemetryLayer;
use tracing_subscriber::Layer;

/// The OTLP layer, or `None` when the endpoint is unset or the exporter cannot
/// be built. Tracing never blocks startup. Spans still queued when the process
/// exits are lost.
pub fn try_build_otel_layer<S>() -> Option<impl Layer<S>>
where
    S: tracing::Subscriber + for<'span> tracing_subscriber::registry::LookupSpan<'span>,
{
    let endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok()?;

    let resource = Resource::builder()
        .with_service_name("caldav-mcp")
        .with_attribute(opentelemetry::KeyValue::new(
            "service.version",
            env!("CARGO_PKG_VERSION"),
        ))
        .build();

    let exporter = match opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint)
        .build()
    {
        Ok(e) => e,
        Err(err) => {
            // The tracing subscriber is not installed yet.
            eprintln!("caldav-mcp: OTLP exporter init failed: {err}; disabling OTel tracing");
            return None;
        }
    };

    let provider = SdkTracerProvider::builder()
        .with_resource(resource)
        .with_batch_exporter(exporter)
        .build();

    let tracer = provider.tracer("caldav-mcp");
    Some(OpenTelemetryLayer::new(tracer))
}
