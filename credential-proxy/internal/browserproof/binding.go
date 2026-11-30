// Package browserproof releases only a workload's private UI proof.
package browserproof

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

type Binding struct {
	SchemaVersion int    `json:"schemaVersion"`
	Owner         string `json:"owner"`
	Subject       string `json:"subject"`
	Registration  string `json:"registration"`
	Slot          string `json:"slot"`
	Resource      string `json:"resource"`
}

func Parse(raw string) (Binding, error) {
	var b Binding
	if len(raw) > 4096 {
		return b, errors.New("BrowserProofBindingRejected")
	}
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return b, errors.New("BrowserProofBindingRejected")
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		token, err = decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || fields[name] != nil {
			return b, errors.New("BrowserProofBindingRejected")
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return b, errors.New("BrowserProofBindingRejected")
		}
		fields[name] = value
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return b, errors.New("BrowserProofBindingRejected")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return b, errors.New("BrowserProofBindingRejected")
	}
	if len(fields) != 6 {
		return b, errors.New("BrowserProofBindingRejected")
	}
	for _, name := range []string{"schemaVersion", "owner", "subject", "registration", "slot", "resource"} {
		if fields[name] == nil {
			return b, errors.New("BrowserProofBindingRejected")
		}
	}
	encoded, _ := json.Marshal(fields)
	if json.Unmarshal(encoded, &b) != nil || b.Validate() != nil {
		return Binding{}, errors.New("BrowserProofBindingRejected")
	}
	return b, nil
}

func (b Binding) Validate() error {
	if b.SchemaVersion != 1 || !regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,17}[a-z0-9])?$`).MatchString(b.Owner) ||
		!regexp.MustCompile(`^[a-f0-9]{16}$`).MatchString(b.Registration) ||
		!regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[1-5][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`).MatchString(b.Subject) ||
		len(b.Slot) > 127 || !regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`).MatchString(b.Slot) ||
		b.Resource != "default/saw-"+b.Owner+"-"+b.Registration+"/browser-proof" {
		return errors.New("BrowserProofBindingRejected")
	}
	return nil
}

func Configuration(raw []byte, b Binding, proof string) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, errors.New("BrowserProofConfigurationRejected") }
	if b.Validate() != nil || len(raw) > 1024*1024 || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(proof) {
		return fail()
	}
	var config map[string]any
	if json.Unmarshal(raw, &config) != nil {
		return fail()
	}
	gateway, ok := config["gateway"].(map[string]any)
	if !ok {
		return fail()
	}
	auth, ok := gateway["auth"].(map[string]any)
	if !ok || auth["mode"] != "trusted-proxy" {
		return fail()
	}
	trusted, ok := auth["trustedProxy"].(map[string]any)
	if !ok || trusted["userHeader"] != "x-saw-relay-identity" {
		return fail()
	}
	users, ok := trusted["allowUsers"].([]any)
	if !ok || len(users) != 1 || users[0] != b.Subject {
		return fail()
	}
	trusted["allowUsers"] = []string{b.Subject + "." + proof}
	data, err := json.Marshal(config)
	if err != nil {
		return fail()
	}
	return data, nil
}
