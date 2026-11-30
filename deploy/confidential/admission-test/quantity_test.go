// SPDX-License-Identifier: Apache-2.0
package main

import (
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"google.golang.org/protobuf/types/known/emptypb"
)

// Empty is a minimal typed schema which omits quantity fields. This models the
// native warning, not a Kubernetes API server. Real admission compiles object
// as dyn; its separate status checker uses the resolved OpenAPI declaration.
func TestQuantityFieldAccessRetainsRuntimeChecks(t *testing.T) {
	typed, err := cel.NewEnv(cel.Types(&emptypb.Empty{}), cel.Variable("parent", cel.ObjectType("google.protobuf.Empty")))
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := cel.NewEnv(cel.Variable("parent", cel.DynType))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"overhead", "sizeLimit"} {
		if _, issues := typed.Compile("has(parent." + field + ")"); issues.Err() == nil {
			t.Fatal("omitted field unexpectedly passed static checking")
		}
	}
	cases := []struct {
		name       string
		expression string
		input      map[string]any
		allowed    bool
	}{
		{"absent-limit", "!has(dyn(parent).sizeLimit)", map[string]any{}, true},
		{"added-limit", "!has(dyn(parent).sizeLimit)", map[string]any{"sizeLimit": "16Mi"}, false},
		{"exact-limit", "has(dyn(parent).sizeLimit) && dyn(parent).sizeLimit == '16Mi'", map[string]any{"sizeLimit": "16Mi"}, true},
		{"changed-limit", "has(dyn(parent).sizeLimit) && dyn(parent).sizeLimit == '16Mi'", map[string]any{"sizeLimit": "32Mi"}, false},
		{"numeric-limit", "has(dyn(parent).sizeLimit) && dyn(parent).sizeLimit == '16Mi'", map[string]any{"sizeLimit": int64(16)}, false},
		{"null-limit", "!has(dyn(parent).sizeLimit)", map[string]any{"sizeLimit": nil}, false},
		{"absent-overhead", "!has(dyn(parent).overhead)", map[string]any{}, true},
		{"added-overhead", "!has(dyn(parent).overhead)", map[string]any{"overhead": map[string]any{"cpu": "250m"}}, false},
		{"exact-overhead", "has(dyn(parent).overhead) && dyn(parent).overhead.size() == 1 && dyn(parent).overhead['cpu'] == '250m'", map[string]any{"overhead": map[string]any{"cpu": "250m"}}, true},
		{"changed-overhead", "has(dyn(parent).overhead) && dyn(parent).overhead.size() == 1 && dyn(parent).overhead['cpu'] == '250m'", map[string]any{"overhead": map[string]any{"cpu": "500m"}}, false},
		{"extra-overhead", "has(dyn(parent).overhead) && dyn(parent).overhead.size() == 1 && dyn(parent).overhead['cpu'] == '250m'", map[string]any{"overhead": map[string]any{"cpu": "250m", "memory": "120Mi"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, issues := typed.Compile(tc.expression); issues.Err() != nil {
				t.Fatal(issues.Err())
			}
			ast, issues := runtime.Compile(tc.expression)
			if issues.Err() != nil {
				t.Fatal(issues.Err())
			}
			program, err := runtime.Program(ast)
			if err != nil {
				t.Fatal(err)
			}
			value, _, err := program.Eval(map[string]any{"parent": tc.input})
			allowed := err == nil && value == types.True
			if allowed != tc.allowed {
				t.Fatal("quantity field decision mismatch")
			}
		})
	}
	if _, issues := typed.Compile("has(parent.unrecognizedField)"); issues.Err() == nil {
		t.Fatal("unrelated field unexpectedly passed static checking")
	}
}
