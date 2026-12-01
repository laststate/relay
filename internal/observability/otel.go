// Package observability provides OpenTelemetry instrumentation for Relay.
package observability

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	oteltrace "go.opentelemetry.io/otel/trace"
)

// Config holds OpenTelemetry configuration.
type Config struct {
	// Enabled is informational. An endpoint alone enables export; Setup
	// returns a no-op when neither endpoint is set.
	Enabled        bool
	TraceEndpoint  string // collector URL or host:port, e.g. "http://otel-collector:4318"
	MetricEndpoint string // collector URL or host:port
	ServiceName    string
	ServiceVersion string
}

// ConfigFromEnv builds a Config from the standard OTEL environment variables.
// An endpoint alone enables export; an empty endpoint disables the exporter.
func ConfigFromEnv(serviceName, serviceVersion string) Config {
	shared := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	traceEndpoint := firstNonEmpty(os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"), shared)
	metricEndpoint := firstNonEmpty(os.Getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"), shared)
	return Config{
		Enabled:        traceEndpoint != "" || metricEndpoint != "",
		TraceEndpoint:  traceEndpoint,
		MetricEndpoint: metricEndpoint,
		ServiceName:    firstNonEmpty(os.Getenv("OTEL_SERVICE_NAME"), serviceName, "laststate-relay"),
		ServiceVersion: serviceVersion,
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// insecureFromEnv reads the standard OTEL_EXPORTER_OTLP_INSECURE flag and
// falls back to the legacy OTEL_INSECURE name. The second return value
// reports whether either variable was set explicitly.
func insecureFromEnv() (insecure bool, set bool) {
	for _, name := range []string{"OTEL_EXPORTER_OTLP_INSECURE", "OTEL_INSECURE"} {
		raw := strings.TrimSpace(os.Getenv(name))
		if raw == "" {
			continue
		}
		value, err := strconv.ParseBool(raw)
		if err != nil {
			continue
		}
		return value, true
	}
	return false, false
}

// endpointTarget splits a collector endpoint into the host:port form the OTLP
// HTTP exporters expect, the URL path (empty when the operator did not set
// one), and whether the connection is plaintext.
//
// A scheme wins over the insecure env flag only when the flag is not set
// explicitly: OTEL_EXPORTER_OTLP_INSECURE is the standard way to force
// plaintext, and it must also be able to override an https:// endpoint.
func endpointTarget(raw string) (hostPort string, path string, insecure bool, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", false, nil
	}
	flagInsecure, flagSet := insecureFromEnv()
	if !strings.Contains(raw, "://") {
		return raw, "", flagInsecure, nil
	}
	parsed, perr := url.Parse(raw)
	if perr != nil {
		return "", "", false, fmt.Errorf("parse otlp endpoint %q: %w", raw, perr)
	}
	if parsed.Host == "" {
		return "", "", false, fmt.Errorf("otlp endpoint %q has no host", raw)
	}
	insecure = parsed.Scheme == "http"
	if flagSet {
		insecure = flagInsecure
	}
	return parsed.Host, parsed.Path, insecure, nil
}

// samplerFromEnv honours the standard OTEL_TRACES_SAMPLER and
// OTEL_TRACES_SAMPLER_ARG variables. The default is parent-based sampling at
// a 100% ratio: it samples root spans like the previous always-sample
// behaviour, but respects an upstream decision not to sample.
func samplerFromEnv() sdktrace.Sampler {
	name := strings.ToLower(strings.TrimSpace(os.Getenv("OTEL_TRACES_SAMPLER")))
	switch name {
	case "always_on":
		return sdktrace.AlwaysSample()
	case "always_off":
		return sdktrace.NeverSample()
	case "parentbased_always_on":
		return sdktrace.ParentBased(sdktrace.AlwaysSample())
	case "parentbased_always_off":
		return sdktrace.ParentBased(sdktrace.NeverSample())
	case "traceidratio", "parentbased_traceidratio":
		ratio := 1.0
		if arg, aerr := strconv.ParseFloat(strings.TrimSpace(os.Getenv("OTEL_TRACES_SAMPLER_ARG")), 64); aerr == nil {
			ratio = arg
		}
		if ratio < 0 {
			ratio = 0
		}
		if ratio > 1 {
			ratio = 1
		}
		if name == "traceidratio" {
			return sdktrace.TraceIDRatioBased(ratio)
		}
		return sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio))
	default:
		return sdktrace.ParentBased(sdktrace.TraceIDRatioBased(1))
	}
}

// Setup configures OpenTelemetry tracing and metrics.
// Returns cleanup function to call on shutdown.
func Setup(ctx context.Context, cfg Config) (func(), error) {
	noop := func() {}
	if cfg.TraceEndpoint == "" && cfg.MetricEndpoint == "" {
		return noop, nil
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(
			semconv.ServiceNameKey.String(cfg.ServiceName),
			semconv.ServiceVersionKey.String(cfg.ServiceVersion),
			attribute.String("relay.instance", os.Getenv("RELAY_INSTANCE_ID")),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("create resource: %w", err)
	}

	cleanups := make([]func(context.Context) error, 0, 2)

	if cfg.TraceEndpoint != "" {
		endpoint, path, insecure, eerr := endpointTarget(cfg.TraceEndpoint)
		if eerr != nil {
			return nil, fmt.Errorf("trace endpoint: %w", eerr)
		}
		opts := []otlptracehttp.Option{otlptracehttp.WithEndpoint(endpoint)}
		if path != "" {
			opts = append(opts, otlptracehttp.WithURLPath(path))
		}
		if insecure {
			opts = append(opts, otlptracehttp.WithInsecure())
		}
		traceExp, err := otlptracehttp.New(ctx, opts...)
		if err != nil {
			return nil, fmt.Errorf("create trace exporter: %w", err)
		}
		tracerProvider := sdktrace.NewTracerProvider(
			sdktrace.WithBatcher(traceExp),
			sdktrace.WithResource(res),
			sdktrace.WithSampler(samplerFromEnv()),
		)
		otel.SetTracerProvider(tracerProvider)
		cleanups = append(cleanups, tracerProvider.Shutdown)
	}

	if cfg.MetricEndpoint != "" {
		endpoint, path, insecure, eerr := endpointTarget(cfg.MetricEndpoint)
		if eerr != nil {
			return nil, fmt.Errorf("metric endpoint: %w", eerr)
		}
		opts := []otlpmetrichttp.Option{otlpmetrichttp.WithEndpoint(endpoint)}
		if path != "" {
			opts = append(opts, otlpmetrichttp.WithURLPath(path))
		}
		if insecure {
			opts = append(opts, otlpmetrichttp.WithInsecure())
		}
		metricExp, err := otlpmetrichttp.New(ctx, opts...)
		if err != nil {
			return nil, fmt.Errorf("create metric exporter: %w", err)
		}
		meterProvider := metric.NewMeterProvider(
			metric.WithResource(res),
			metric.WithReader(metric.NewPeriodicReader(metricExp,
				metric.WithInterval(10*time.Second))),
		)
		otel.SetMeterProvider(meterProvider)
		cleanups = append(cleanups, meterProvider.Shutdown)
	}

	cleanup := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, shutdown := range cleanups {
			_ = shutdown(shutdownCtx)
		}
	}

	return cleanup, nil
}

// StartSpan creates a new span with common Relay attributes.
func StartSpan(ctx context.Context, name string, attrs ...attribute.KeyValue) (context.Context, oteltrace.Span) {
	spanCtx, span := otel.Tracer("relay").Start(ctx, name)
	for _, attr := range attrs {
		span.SetAttributes(attr)
	}
	return spanCtx, span
}
