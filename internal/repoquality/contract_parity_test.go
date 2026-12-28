package repoquality

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestContractParity(t *testing.T) {
	root := "../.."
	paths, err := filepath.Glob(filepath.Join(root, protoDir, "*.proto"))
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range paths {
		paths[i] = strings.TrimPrefix(p, root+"/")
	}
	proto, api := contractSources(root, paths)
	if bad := compareContract(proto, api); len(bad) != 0 {
		t.Fatal(bad)
	}
	dir := t.TempDir()
	breaker := protoDir + "breaker.proto"
	changed := strings.Replace(proto, "optional string addr_count", "optional uint64 addr_count", 1)
	writeCoverageFixture(t, dir, contractPath, api)
	writeCoverageFixture(t, dir, breaker, changed)
	if got := contractParity(dir, []string{breaker}); len(got) == 0 || got[0].Message != "BreakerBaseline differs" {
		t.Fatal("expected addr_count type mismatch", got)
	}

	for _, pair := range [][2]string{
		{"operationId: GetHealth", ""},
		{"name: family\n      in: query", "name: version\n      in: query"},
		{"/v1/targets/{target_id}", "/v1/targets/{target}"},
		{"get:\n      operationId: GetStatus", "post:\n      operationId: GetStatus"},
		{"#/components/schemas/Health", "#/components/schemas/Run"},
		{"#/components/schemas/ReasonRequest", "#/components/schemas/StartRunRequest"},
		{"live:\n          type: boolean", "live:\n          type: integer"},
		{"items:\n          type: array", "items:\n          type: string"},
		{"required: [items, next_cursor]", "required: [items]"},
		{"actor, key_id, operation", "actor, operation"},
		{"format: date-time", "format: date"},
		{"operationId: GetStatus", "operationId: GetStatus\n      operationId: Extra"},
		{"ipv4, ipv6", "ipv4, ipv5"},
		{"checked_at:", "checked_on:"},
		{"operationId: GetHealth", "operationId: WatchEvents"},
	} {
		if len(compareContract(proto, strings.ReplaceAll(api, pair[0], pair[1]))) == 0 {
			t.Error(pair)
		}
	}

	swapped := strings.NewReplacer("operationId: GetHealth", "operationId: GetStatus",
		"operationId: GetStatus", "operationId: GetHealth").Replace(api)
	if len(compareContract(proto, swapped)) == 0 {
		t.Error("swapped operations")
	}
	for _, pair := range [][2]string{
		{"GetRun(GetRunRequest)", "GetRun(GetTargetRequest)"},
		{"returns (GetRunResponse)", "returns (StartRunResponse)"},
		{
			"string country = 1;\n  AddressFamily family",
			"string country = 1;\n  AddressFamily version",
		},
		{"AddressFamily family = 2;", "string family = 2;"},
		{"GetTargetRequest {\n  TargetKind target", "GetTargetRequest {\n  TargetKind other"},
		{"repeated Prefix items", "Prefix items"},
		{"optional uint32 ipv4_prefixes", "uint32 ipv4_prefixes"},
		{"bool dry_run", "uint32 dry_run"},
		{"BreakerKey key = 1;", "BreakerKey other = 1;"},
	} {
		if len(compareContract(strings.ReplaceAll(proto, pair[0], pair[1]), api)) == 0 {
			t.Error(pair)
		}
	}
}
