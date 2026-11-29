// SPDX-License-Identifier: Apache-2.0
// Generate in a module that pins k8s.io/api v0.35.2. Contains no cluster data.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"runtime/debug"
	"strings"

	core "k8s.io/api/core/v1"
)

type shape struct {
	Kind   string            `json:"kind"`
	Fields map[string]string `json:"fields,omitempty"`
	Item   string            `json:"item,omitempty"`
}

var types = map[string]shape{}

func describe(t reflect.Type) string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	name := t.PkgPath() + "." + t.Name()
	if t.Name() == "" {
		name = t.String()
	}
	if _, exists := types[name]; exists {
		return name
	}
	switch name {
	case "k8s.io/apimachinery/pkg/api/resource.Quantity", "k8s.io/apimachinery/pkg/apis/meta/v1.Time", "k8s.io/apimachinery/pkg/apis/meta/v1.MicroTime":
		types[name] = shape{Kind: "string"}
		return name
	case "k8s.io/apimachinery/pkg/util/intstr.IntOrString":
		types[name] = shape{Kind: "int-or-string"}
		return name
	}
	types[name] = shape{Kind: "pending"}
	result := shape{}
	switch t.Kind() {
	case reflect.Struct:
		result.Kind = "object"
		result.Fields = map[string]string{}
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			if !field.IsExported() {
				continue
			}
			tag := strings.Split(field.Tag.Get("json"), ",")[0]
			if tag == "-" {
				continue
			}
			child := describe(field.Type)
			if tag == "" && field.Anonymous {
				for key, value := range types[child].Fields {
					result.Fields[key] = value
				}
			} else {
				if tag == "" {
					tag = field.Name
				}
				result.Fields[tag] = child
			}
		}
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			panic("UnsupportedPodFieldMap")
		}
		result = shape{Kind: "map", Item: describe(t.Elem())}
	case reflect.Slice, reflect.Array:
		result = shape{Kind: "list", Item: describe(t.Elem())}
	case reflect.String:
		result.Kind = "string"
	case reflect.Bool:
		result.Kind = "boolean"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint32, reflect.Uint64:
		result.Kind = "integer"
	case reflect.Float32, reflect.Float64:
		result.Kind = "number"
	default:
		panic("UnsupportedPodFieldType")
	}
	types[name] = result
	return name
}

func main() {
	info, ok := debug.ReadBuildInfo()
	found := false
	if ok {
		for _, dep := range info.Deps {
			if dep.Path == "k8s.io/api" && dep.Version == "v0.35.2" && dep.Replace == nil {
				found = true
			}
		}
	}
	if !found {
		fmt.Fprintln(os.Stderr, "PodFieldSourceRevisionRejected")
		os.Exit(1)
	}
	root := describe(reflect.TypeOf(core.PodSpec{}))
	value := map[string]any{"schemaVersion": 1, "source": "k8s.io/api@v0.35.2", "root": root, "types": types}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if encoder.Encode(value) != nil {
		os.Exit(1)
	}
}
