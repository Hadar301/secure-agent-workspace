// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"text/template"
)

func TestSecretIdentityProjection(t *testing.T) {
	path := os.Getenv("SAW_SECRET_IDENTITY_TEMPLATE")
	if path == "" {
		t.Skip("the Python source test supplies the canonical template")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("TemplateSourceUnavailable")
	}
	program, err := template.New("identity").Parse(string(raw))
	if err != nil {
		t.Fatal("TemplateSourceRejected")
	}
	source := map[string]any{
		"type": "Opaque", "immutable": true,
		"data":       map[string]any{"tls.key": "private-input-must-not-appear"},
		"stringData": map[string]any{"api_key": "private-input-must-not-appear"},
		"metadata": map[string]any{
			"name":      "os-sandbox-01234567-89ab-4cde-8fab-0123456789ab-abcdef012345",
			"namespace": "saw-alice", "uid": "00000000-0000-4000-8000-000000000803", "resourceVersion": "1",
			"annotations":     map[string]any{"private": "private-input-must-not-appear"},
			"labels":          map[string]any{"openshell.ai/managed-by": "openshell", "openshell.ai/sandbox-id": "01234567-89ab-4cde-8fab-0123456789ab", "openshell.ai/component": "sandbox-bootstrap", "unrelated": "private-input-must-not-appear"},
			"ownerReferences": []any{map[string]any{"apiVersion": "v1", "kind": "Pod", "name": "notebook", "uid": "00000000-0000-4000-8000-000000000100", "controller": false, "blockOwnerDeletion": false}},
		},
	}
	var output bytes.Buffer
	if err = program.Execute(&output, source); err != nil {
		t.Fatal("IdentityProjectionFailed")
	}
	if strings.Contains(output.String(), "private-input") {
		t.Fatal("IdentityProjectionLeakedInput")
	}
	var projected map[string]any
	if err = json.Unmarshal(output.Bytes(), &projected); err != nil {
		t.Fatal("IdentityProjectionNotJSON")
	}
	if len(projected) != 5 || projected["kind"] != "SecretIdentity" || projected["immutable"] != true {
		t.Fatal("IdentityProjectionShapeChanged")
	}
	metadata, ok := projected["metadata"].(map[string]any)
	if !ok || metadata["uid"] != "00000000-0000-4000-8000-000000000803" {
		t.Fatal("IdentityProjectionUIDChanged")
	}
	if _, found := metadata["annotations"]; found {
		t.Fatal("IdentityProjectionIncludedAnnotations")
	}
}
