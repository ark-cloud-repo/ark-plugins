package manifestcheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func loadSchema(t *testing.T, root string) map[string]any {
	t.Helper()
	schemaPath := os.Getenv("ARK_PLUGIN_SCHEMA_PATH")
	if schemaPath == "" {
		schemaPath = filepath.Clean(filepath.Join(root, "..", "ark-proto", "schemas", "plugin-manifest.schema.json"))
	}
	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("read schema %s: %v", schemaPath, err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("parse schema %s: %v", schemaPath, err)
	}
	return schema
}

func validateAgainstSchema(path string, value any, schema map[string]any) error {
	if c, hasConst := schema["const"]; hasConst {
		if !reflect.DeepEqual(value, c) {
			return fmt.Errorf("%s: expected const %v, got %v", path, c, value)
		}
	}

	if enumRaw, hasEnum := schema["enum"].([]any); hasEnum {
		matched := false
		for _, option := range enumRaw {
			if reflect.DeepEqual(value, option) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: value %v not in enum %v", path, value, enumRaw)
		}
	}

	expectedType, _ := schema["type"].(string)
	switch expectedType {
	case "object":
		obj, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: expected object, got %T", path, value)
		}
		if reqRaw, hasReq := schema["required"].([]any); hasReq {
			for _, r := range reqRaw {
				key, _ := r.(string)
				if _, exists := obj[key]; !exists {
					return fmt.Errorf("%s: missing required field %q", path, key)
				}
			}
		}
		props, _ := schema["properties"].(map[string]any)
		if addl, hasAddl := schema["additionalProperties"].(bool); hasAddl && !addl {
			for k := range obj {
				if _, allowed := props[k]; !allowed {
					return fmt.Errorf("%s: unexpected additional property %q", path, k)
				}
			}
		}
		for k, v := range obj {
			if propSchema, exists := props[k].(map[string]any); exists {
				if err := validateAgainstSchema(path+"."+k, v, propSchema); err != nil {
					return err
				}
			}
		}
	case "array":
		arr, ok := value.([]any)
		if !ok {
			return fmt.Errorf("%s: expected array, got %T", path, value)
		}
		if uniq, _ := schema["uniqueItems"].(bool); uniq {
			seen := make([]any, 0, len(arr))
			for i, item := range arr {
				for _, prev := range seen {
					if reflect.DeepEqual(item, prev) {
						return fmt.Errorf("%s[%d]: duplicate item %v", path, i, item)
					}
				}
				seen = append(seen, item)
			}
		}
		if itemSchema, ok := schema["items"].(map[string]any); ok {
			for i, item := range arr {
				if err := validateAgainstSchema(fmt.Sprintf("%s[%d]", path, i), item, itemSchema); err != nil {
					return err
				}
			}
		}
	case "string":
		s, ok := value.(string)
		if !ok {
			return fmt.Errorf("%s: expected string, got %T", path, value)
		}
		length := utf8.RuneCountInString(s)
		if minLen, ok := asInt(schema["minLength"]); ok && length < minLen {
			return fmt.Errorf("%s: string %q length %d < minLength %d", path, s, length, minLen)
		}
		if maxLen, ok := asInt(schema["maxLength"]); ok && length > maxLen {
			return fmt.Errorf("%s: string %q length %d > maxLength %d", path, s, length, maxLen)
		}
		if pat, ok := schema["pattern"].(string); ok {
			re, err := regexp.Compile(pat)
			if err != nil {
				return fmt.Errorf("%s: compile pattern %q: %w", path, pat, err)
			}
			if !re.MatchString(s) {
				return fmt.Errorf("%s: string %q does not match pattern %q", path, s, pat)
			}
		}
	case "integer":
		iv, ok := asInt(value)
		if !ok {
			return fmt.Errorf("%s: expected integer, got %T", path, value)
		}
		if minVal, ok := asInt(schema["minimum"]); ok && iv < minVal {
			return fmt.Errorf("%s: integer %d < minimum %d", path, iv, minVal)
		}
	}

	return nil
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		if float64(int(n)) == n {
			return int(n), true
		}
		return 0, false
	default:
		return 0, false
	}
}

func decodeYAMLMap(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	return doc
}

func TestValidatePluginManifestsAgainstSchema(t *testing.T) {
	root := repoRoot(t)
	schema := loadSchema(t, root)

	cases := []struct {
		dir          string
		id           string
		routePath    string
		targetDomain string
		version      string
	}{
		{
			dir:          "ext-dns-dhcp",
			id:           "ext-dns-dhcp",
			routePath:    "/extensions/dns-dhcp",
			targetDomain: "subnet",
			version:      "1.4.0",
		},
		{
			dir:          "faas-kata",
			id:           "faas-kata",
			routePath:    "/extensions/faas-kata",
			targetDomain: "workload",
			version:      "0.9.2",
		},
		{
			dir:          "ai-jev-mcp",
			id:           "ai-jev-mcp",
			routePath:    "/extensions/jev-assistant",
			targetDomain: "workload",
			version:      "0.6.0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.dir, func(t *testing.T) {
			manifestPath := filepath.Join(root, tc.dir, "plugin.yaml")
			doc := decodeYAMLMap(t, manifestPath)
			if err := validateAgainstSchema("$", doc, schema); err != nil {
				t.Fatalf("schema validation failed for %s: %v", manifestPath, err)
			}

			meta := doc["metadata"].(map[string]any)
			if meta["id"] != tc.id {
				t.Fatalf("expected metadata.id=%q, got %v", tc.id, meta["id"])
			}
			if meta["version"] != tc.version {
				t.Fatalf("expected metadata.version=%q, got %v", tc.version, meta["version"])
			}

			spec := doc["spec"].(map[string]any)
			helm := spec["helmChart"].(map[string]any)
			if helm["namespace"] != "ark-plugins" {
				t.Fatalf("expected helmChart.namespace=ark-plugins, got %v", helm["namespace"])
			}
			if helm["version"] != tc.version {
				t.Fatalf("expected helmChart.version=%q, got %v", tc.version, helm["version"])
			}

			uiHooks := spec["uiHooks"].(map[string]any)
			sidebar := uiHooks["sidebarMenu"].([]any)
			if len(sidebar) == 0 || sidebar[0].(map[string]any)["routePath"] != tc.routePath {
				t.Fatalf("expected first sidebarMenu routePath=%q, got %v", tc.routePath, sidebar)
			}
			tabs := uiHooks["inspectorTabs"].([]any)
			if len(tabs) == 0 || tabs[0].(map[string]any)["targetDomain"] != tc.targetDomain {
				t.Fatalf("expected first inspectorTabs targetDomain=%q, got %v", tc.targetDomain, tabs)
			}
		})
	}
}

func TestSchemaValidatorRejectsViolations(t *testing.T) {
	root := repoRoot(t)
	schema := loadSchema(t, root)

	badAdditional := decodeYAMLMap(t, filepath.Join(root, "ext-dns-dhcp", "plugin.yaml"))
	badAdditional["extraField"] = "nope"
	if err := validateAgainstSchema("$", badAdditional, schema); err == nil {
		t.Fatal("expected error for root additionalProperties")
	}

	badRoute := decodeYAMLMap(t, filepath.Join(root, "faas-kata", "plugin.yaml"))
	badRoute["spec"].(map[string]any)["uiHooks"].(map[string]any)["sidebarMenu"].([]any)[0].(map[string]any)["routePath"] = "/plugins/faas"
	if err := validateAgainstSchema("$", badRoute, schema); err == nil {
		t.Fatal("expected error for routePath not starting with /extensions/")
	}

	badCap := decodeYAMLMap(t, filepath.Join(root, "ai-jev-mcp", "plugin.yaml"))
	badCap["spec"].(map[string]any)["requiredCapabilities"] = []any{"invalid-cap"}
	if err := validateAgainstSchema("$", badCap, schema); err == nil {
		t.Fatal("expected error for invalid capability")
	}

	badDomain := decodeYAMLMap(t, filepath.Join(root, "ai-jev-mcp", "plugin.yaml"))
	badDomain["spec"].(map[string]any)["uiHooks"].(map[string]any)["inspectorTabs"].([]any)[0].(map[string]any)["targetDomain"] = "cluster"
	if err := validateAgainstSchema("$", badDomain, schema); err == nil {
		t.Fatal("expected error for invalid targetDomain")
	}
}

func TestParseHelmChartsAndValues(t *testing.T) {
	root := repoRoot(t)

	charts := []struct {
		plugin    string
		version   string
		templates []string
	}{
		{
			plugin:    "ext-dns-dhcp",
			version:   "1.4.0",
			templates: []string{"deployment.yaml", "service.yaml", "rbac.yaml", "configmap.yaml"},
		},
		{
			plugin:    "faas-kata",
			version:   "0.9.2",
			templates: []string{"runtimeclass.yaml", "crd-arkfunction.yaml", "deployment.yaml", "rbac.yaml"},
		},
		{
			plugin:    "ai-jev-mcp",
			version:   "0.6.0",
			templates: []string{"deployment.yaml", "service.yaml", "networkpolicy.yaml"},
		},
	}

	for _, ch := range charts {
		t.Run(ch.plugin, func(t *testing.T) {
			chartDir := filepath.Join(root, ch.plugin, "charts", ch.plugin)
			chartYAML := decodeYAMLMap(t, filepath.Join(chartDir, "Chart.yaml"))
			if chartYAML["apiVersion"] != "v2" {
				t.Fatalf("expected Chart.yaml apiVersion v2, got %v", chartYAML["apiVersion"])
			}
			if chartYAML["name"] != ch.plugin {
				t.Fatalf("expected Chart.yaml name %q, got %v", ch.plugin, chartYAML["name"])
			}
			if chartYAML["version"] != ch.version {
				t.Fatalf("expected Chart.yaml version %q, got %v", ch.version, chartYAML["version"])
			}

			valuesYAML := decodeYAMLMap(t, filepath.Join(chartDir, "values.yaml"))
			if len(valuesYAML) == 0 {
				t.Fatal("values.yaml parsed empty")
			}

			for _, tmpl := range ch.templates {
				tmplPath := filepath.Join(chartDir, "templates", tmpl)
				info, err := os.Stat(tmplPath)
				if err != nil || info.Size() == 0 {
					t.Fatalf("missing or empty template %s: %v", tmplPath, err)
				}
			}
		})
	}

	rcPath := filepath.Join(root, "faas-kata", "charts", "faas-kata", "templates", "runtimeclass.yaml")
	raw, err := os.ReadFile(rcPath)
	if err != nil {
		t.Fatalf("read runtimeclass.yaml: %v", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var names []string
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode runtimeclass.yaml document: %v", err)
		}
		if doc["kind"] != "RuntimeClass" {
			t.Fatalf("expected RuntimeClass kind, got %v", doc["kind"])
		}
		meta := doc["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		names = append(names, name)
		sched := doc["scheduling"].(map[string]any)
		sel := sched["nodeSelector"].(map[string]any)
		if sel["node-role.cloudos.io/compute"] != "true" {
			t.Fatalf("runtimeclass %s missing compute nodeSelector: %v", name, sel)
		}
	}
	for _, expected := range []string{"kata-qemu", "kata-clh"} {
		if !slices.Contains(names, expected) {
			t.Fatalf("runtimeclass.yaml missing %q (got %v)", expected, names)
		}
	}

	dockerfileChecks := []string{
		filepath.Join(root, "ext-dns-dhcp", "Dockerfile"),
		filepath.Join(root, "faas-kata", "Dockerfile"),
		filepath.Join(root, "ai-jev-mcp", "Dockerfile"),
	}
	for _, df := range dockerfileChecks {
		b, err := os.ReadFile(df)
		if err != nil || !strings.Contains(string(b), "FROM ") {
			t.Fatalf("invalid Dockerfile %s: %v", df, err)
		}
	}

	jevChart := decodeYAMLMap(t, filepath.Join(root, "ai-jev-mcp", "charts", "ai-jev-mcp", "Chart.yaml"))
	jevValues := decodeYAMLMap(t, filepath.Join(root, "ai-jev-mcp", "charts", "ai-jev-mcp", "values.yaml"))
	jevPlugin := decodeYAMLMap(t, filepath.Join(root, "ai-jev-mcp", "plugin.yaml"))
	jevImage, _ := jevValues["image"].(map[string]any)
	wantTag := "0.6.0"
	if jevChart["version"] != wantTag || jevChart["appVersion"] != wantTag {
		t.Fatalf("expected Chart version/appVersion=%s, got version=%v appVersion=%v", wantTag, jevChart["version"], jevChart["appVersion"])
	}
	if jevImage["tag"] != wantTag {
		t.Fatalf("expected values.yaml image.tag=%s, got %v", wantTag, jevImage["tag"])
	}
	if jevPlugin["metadata"].(map[string]any)["version"] != wantTag ||
		jevPlugin["spec"].(map[string]any)["helmChart"].(map[string]any)["version"] != wantTag {
		t.Fatalf("plugin.yaml versions must match %s", wantTag)
	}
	workflowBytes, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatalf("read release.yml: %v", err)
	}
	if !strings.Contains(string(workflowBytes), "ghcr.io/ark-cloud-repo/ai-jev-mcp:"+wantTag) {
		t.Fatalf("release.yml must publish ghcr.io/ark-cloud-repo/ai-jev-mcp:%s", wantTag)
	}
}
