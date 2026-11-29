// SPDX-License-Identifier: Apache-2.0
// Evaluate generated native-policy decisions offline. Not an API admission server.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
)

type expression struct {
	Name       string `json:"name"`
	Expression string `json:"expression"`
}
type policy struct {
	Spec struct {
		Conditions  []expression `json:"matchConditions"`
		Variables   []expression `json:"variables"`
		Validations []expression `json:"validations"`
	} `json:"spec"`
}
type testCase struct {
	Name    string         `json:"name"`
	Input   map[string]any `json:"input"`
	Allowed bool           `json:"allowed"`
}

func numbers(value any) any {
	switch typed := value.(type) {
	case float64:
		if typed == float64(int64(typed)) {
			return int64(typed)
		}
	case map[string]any:
		for key, child := range typed {
			typed[key] = numbers(child)
		}
	case []any:
		for i, child := range typed {
			typed[i] = numbers(child)
		}
	}
	return value
}

func load(path string, target any) {
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, target) != nil {
		fmt.Fprintln(os.Stderr, "AdmissionTestInputRejected")
		os.Exit(2)
	}
}

func compile(env *cel.Env, expressions []expression) []cel.Program {
	result := []cel.Program{}
	for _, item := range expressions {
		ast, issues := env.Compile(item.Expression)
		if issues.Err() != nil {
			fmt.Fprintln(os.Stderr, "AdmissionTestCompileRejected")
			os.Exit(2)
		}
		program, err := env.Program(ast)
		if err != nil {
			fmt.Fprintln(os.Stderr, "AdmissionTestCompileRejected")
			os.Exit(2)
		}
		result = append(result, program)
	}
	return result
}

func truth(program cel.Program, input map[string]any) bool {
	value, _, err := program.Eval(input)
	return err == nil && value == types.True
}

func main() {
	policyPath := flag.String("policy", "", "public policy JSON")
	casesPath := flag.String("cases", "", "synthetic test cases JSON")
	flag.Parse()
	var definition policy
	var cases []testCase
	load(*policyPath, &definition)
	load(*casesPath, &cases)
	env, err := cel.NewEnv(cel.Variable("object", cel.DynType), cel.Variable("oldObject", cel.DynType),
		cel.Variable("params", cel.DynType), cel.Variable("request", cel.DynType), cel.Variable("variables", cel.DynType))
	if err != nil {
		os.Exit(2)
	}
	conditions := compile(env, definition.Spec.Conditions)
	variables := compile(env, definition.Spec.Variables)
	validations := compile(env, definition.Spec.Validations)
	failed := 0
	for _, item := range cases {
		input := numbers(item.Input).(map[string]any)
		values := map[string]any{}
		input["variables"] = values
		matched, conditionError := true, false
		for _, program := range conditions {
			value, _, err := program.Eval(input)
			if err != nil || types.IsError(value) {
				conditionError = true
				break
			}
			if value != types.True {
				matched = false
				break
			}
		}
		allowed := !conditionError
		if matched && allowed {
			for i, program := range variables {
				value, _, err := program.Eval(input)
				if err != nil || types.IsError(value) {
					allowed = false
					break
				}
				values[definition.Spec.Variables[i].Name] = value
			}
			if allowed {
				for _, program := range validations {
					if !truth(program, input) {
						allowed = false
						break
					}
				}
			}
		}
		if allowed != item.Allowed {
			// Names are generated case labels, never user data or expressions.
			fmt.Fprintln(os.Stderr, "AdmissionTestDecisionMismatch", item.Name)
			failed++
		}
	}
	if failed != 0 {
		os.Exit(1)
	}
	fmt.Printf("%d native CEL decisions passed\n", len(cases))
}
