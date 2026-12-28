package telemetry

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/goleak"
)

func TestControlPlaneFailures(t *testing.T) {
	defer goleak.VerifyNone(t)
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg, "US")
	m.ObserveControlPlaneAuthFailure("NONCE_REUSED")
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == "georoute_control_plane_auth_failures_total" {
			metric := family.GetMetric()[0]
			if metric.GetCounter().GetValue() != 1 || metric.GetLabel()[0].GetValue() != "NONCE_REUSED" {
				t.Fatal(metric)
			}
			return
		}
	}
	t.Fatal("missing authentication failure counter")
}
