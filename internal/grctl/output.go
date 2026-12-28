package grctl

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode"

	"go.yaml.in/yaml/v4"

	"github.com/ioplane/georoute/internal/controlplane/client"
)

func escape(s string, machine bool) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsControl(r) && !machine:
			fmt.Fprintf(&b, "\\x%02X", r)
		case unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r):
			fmt.Fprintf(&b, "\\u%04X", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func render(w io.Writer, mode string, value any) error {
	b, err := json.Marshal(value, json.Deterministic(true))
	if err != nil {
		return fmt.Errorf("encode output: %w", err)
	}
	if mode == jsonMode {
		return write(w, []byte(escape(string(b), true)+"\n"))
	}
	var tree any
	if err = json.Unmarshal(b, &tree); err != nil {
		return fmt.Errorf("prepare output: %w", err)
	}
	if mode == yamlMode {
		node := yamlNode(tree)
		b, err = yaml.Marshal(node)
		if err != nil {
			return fmt.Errorf("encode YAML: %w", err)
		}
		return write(w, []byte(strings.Join(escapedLines(string(b)), "\n")))
	}
	return table(w, tree)
}

func write(w io.Writer, b []byte) error {
	if _, err := w.Write(b); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func yamlNode(v any) *yaml.Node {
	switch x := v.(type) {
	case string:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: x}
	case map[string]any:
		n := &yaml.Node{Kind: yaml.MappingNode}
		for _, k := range slices.Sorted(maps.Keys(x)) {
			n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}, yamlNode(x[k]))
		}
		return n
	case []any:
		n := &yaml.Node{Kind: yaml.SequenceNode}
		for _, item := range x {
			n.Content = append(n.Content, yamlNode(item))
		}
		return n
	case bool:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(x)}
	case nil:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}
	default:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: fmt.Sprint(x)}
	}
}

func table(w io.Writer, tree any) error {
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	row, ok := tree.(map[string]any)
	if !ok {
		return client.ErrResponse
	}
	if items, list := row["items"].([]any); list {
		if err := rows(tw, items); err != nil {
			return err
		}
		delete(row, "items")
	}
	for _, k := range slices.Sorted(maps.Keys(row)) {
		label := escape(strings.ToUpper(k), false)
		if _, err := fmt.Fprintf(tw, "%s\t%s\n", label, escape(fmt.Sprint(row[k]), false)); err != nil {
			return fmt.Errorf("format row: %w", err)
		}
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("flush table: %w", err)
	}
	return write(w, buf.Bytes())
}

func rows(w io.Writer, items []any) error {
	if len(items) == 0 {
		return nil
	}
	records := make([]map[string]any, len(items))
	keys := make(map[string]struct{})
	for i, item := range items {
		row, ok := item.(map[string]any)
		if !ok {
			return client.ErrResponse
		}
		records[i] = row
		for k := range row {
			keys[k] = struct{}{}
		}
	}
	columns := make([]string, 0, len(keys))
	if _, ok := keys["prefix"]; ok {
		columns = []string{"prefix", "family", "policy"}
		for _, k := range columns {
			delete(keys, k)
		}
	}
	columns = append(columns, slices.Sorted(maps.Keys(keys))...)
	header := make([]string, len(columns))
	for i, k := range columns {
		header[i] = escape(strings.ToUpper(k), false)
	}
	if err := write(w, []byte(strings.Join(header, "\t")+"\n")); err != nil {
		return err
	}
	for _, row := range records {
		fields := make([]string, len(columns))
		for i, k := range columns {
			if value, ok := row[k]; ok {
				fields[i] = escape(fmt.Sprint(value), false)
			}
		}
		if err := write(w, []byte(strings.Join(fields, "\t")+"\n")); err != nil {
			return err
		}
	}
	return nil
}

func report(w io.Writer, mode string, err error) int {
	if err == nil {
		return 0
	}
	f := client.Classify(err)
	var e error
	if mode == jsonMode || mode == yamlMode {
		e = render(w, jsonMode, map[string]any{"code": f.Code, "message": f.Message, "reason": f.Reason})
	} else {
		e = write(w, []byte(escape(f.Message, false)+"\n"))
	}
	if e != nil {
		return client.Runtime
	}
	return f.Code
}

func escapedLines(s string) []string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = escape(line, true)
	}
	return lines
}
