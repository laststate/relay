// SPDX-License-Identifier: Apache-2.0
package observability

import (
	"testing"
)

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "")
	t.Setenv("OTEL_SERVICE_NAME", "")

	cfg := ConfigFromEnv("laststate-relay", "1.2.3")
	if cfg.Enabled {
		t.Error("expected disabled when no endpoint is set")
	}
	if cfg.TraceEndpoint != "" || cfg.MetricEndpoint != "" {
		t.Errorf("expected empty endpoints, got %q/%q", cfg.TraceEndpoint, cfg.MetricEndpoint)
	}
	if cfg.ServiceName != "laststate-relay" {
		t.Errorf("service name = %q, want laststate-relay", cfg.ServiceName)
	}

	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318")
	cfg = ConfigFromEnv("laststate-relay", "1.2.3")
	if !cfg.Enabled {
		t.Error("expected enabled when a shared endpoint is set")
	}
	if cfg.TraceEndpoint != "http://collector:4318" || cfg.MetricEndpoint != "http://collector:4318" {
		t.Errorf("shared endpoint not applied: %q/%q", cfg.TraceEndpoint, cfg.MetricEndpoint)
	}

	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "http://metrics:4318")
	cfg = ConfigFromEnv("laststate-relay", "1.2.3")
	if cfg.MetricEndpoint != "http://metrics:4318" {
		t.Errorf("metric endpoint = %q, want http://metrics:4318", cfg.MetricEndpoint)
	}
	if cfg.TraceEndpoint != "http://collector:4318" {
		t.Errorf("trace endpoint = %q, want the shared endpoint", cfg.TraceEndpoint)
	}

	t.Setenv("OTEL_SERVICE_NAME", "from-env")
	cfg = ConfigFromEnv("laststate-relay", "1.2.3")
	if cfg.ServiceName != "from-env" {
		t.Errorf("service name = %q, want from-env", cfg.ServiceName)
	}
}

func TestEndpointTarget(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_INSECURE", "")
	t.Setenv("OTEL_INSECURE", "")

	host, path, insecure, err := endpointTarget("http://collector:4318")
	if err != nil {
		t.Fatal(err)
	}
	if host != "collector:4318" {
		t.Errorf("host = %q, want collector:4318", host)
	}
	if path != "" {
		t.Errorf("path = %q, want empty", path)
	}
	if !insecure {
		t.Error("http scheme must select plaintext")
	}

	host, path, insecure, err = endpointTarget("https://collector:4318")
	if err != nil {
		t.Fatal(err)
	}
	if host != "collector:4318" || path != "" || insecure {
		t.Errorf("https endpoint = %q %q %v", host, path, insecure)
	}

	host, path, insecure, err = endpointTarget("http://collector:4318/v1/traces")
	if err != nil {
		t.Fatal(err)
	}
	if host != "collector:4318" {
		t.Errorf("host = %q, want collector:4318", host)
	}
	if path != "/v1/traces" {
		t.Errorf("path = %q, want /v1/traces", path)
	}
	if !insecure {
		t.Error("http scheme must select plaintext")
	}

	host, path, insecure, err = endpointTarget("collector:4318")
	if err != nil {
		t.Fatal(err)
	}
	if host != "collector:4318" || path != "" || insecure {
		t.Errorf("scheme-less endpoint = %q %q %v", host, path, insecure)
	}

	if _, _, _, err := endpointTarget("http://"); err == nil {
		t.Error("expected an error for an endpoint without a host")
	}
}

func TestEndpointTargetInsecureFlag(t *testing.T) {
	t.Setenv("OTEL_INSECURE", "")

	// The standard variable must win over an https scheme.
	t.Setenv("OTEL_EXPORTER_OTLP_INSECURE", "true")
	_, _, insecure, err := endpointTarget("https://collector:4318")
	if err != nil {
		t.Fatal(err)
	}
	if !insecure {
		t.Error("OTEL_EXPORTER_OTLP_INSECURE=true must force plaintext")
	}

	// The legacy variable still works.
	t.Setenv("OTEL_EXPORTER_OTLP_INSECURE", "")
	t.Setenv("OTEL_INSECURE", "true")
	_, _, insecure, err = endpointTarget("collector:4318")
	if err != nil {
		t.Fatal(err)
	}
	if !insecure {
		t.Error("OTEL_INSECURE=true must force plaintext")
	}
}

func TestSamplerFromEnv(t *testing.T) {
	t.Setenv("OTEL_TRACES_SAMPLER", "")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "")

	if samplerFromEnv() == nil {
		t.Error("expected a default sampler")
	}

	t.Setenv("OTEL_TRACES_SAMPLER", "always_off")
	sampler := samplerFromEnv()
	if sampler.Description() == "AlwaysOnSampler" {
		t.Errorf("sampler = %s, want always_off", sampler.Description())
	}

	t.Setenv("OTEL_TRACES_SAMPLER", "traceidratio")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0.25")
	if samplerFromEnv() == nil {
		t.Error("expected a ratio sampler")
	}
}
