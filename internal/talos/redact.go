package talos

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

const redactedPlaceholder = "<REDACTED>"

// RedactSensitiveConfigYAML returns a multi-document Talos YAML representation with all
// CA private keys, service-account keys, bootstrap tokens, and encryption secrets replaced
// by "<REDACTED>" so viewers and diff callers never receive secret material (S-0008 R3).
func RedactSensitiveConfigYAML(rawYAML []byte) ([]byte, error) {
	dec := yaml.NewDecoder(bytes.NewReader(rawYAML))
	var out bytes.Buffer
	first := true
	for {
		var doc any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if doc == nil {
			continue
		}
		redactNode(doc, "")
		if !first {
			out.WriteString("---\n")
		}
		first = false
		enc := yaml.NewEncoder(&out)
		enc.SetIndent(2)
		if err := enc.Encode(doc); err != nil {
			_ = enc.Close()
			return nil, err
		}
		if err := enc.Close(); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}

// ContainsIssuingPrivateKeys returns true if any YAML document in rawYAML contains
// CA, etcd CA, aggregator CA, service-account, or machine CA private key material (S-0008 R3).
func ContainsIssuingPrivateKeys(rawYAML []byte) bool {
	if bytes.Contains(rawYAML, []byte("PRIVATE KEY")) {
		return true
	}
	dec := yaml.NewDecoder(bytes.NewReader(rawYAML))
	for {
		var doc any
		err := dec.Decode(&doc)
		if err != nil {
			return false
		}
		if hasIssuingKey(doc, "") {
			return true
		}
	}
}

func redactNode(v any, parentKey string) {
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			lk := strings.ToLower(k)
			lp := strings.ToLower(parentKey)
			if isSensitiveLeaf(lp, lk, val) {
				node[k] = redactedPlaceholder
				continue
			}
			redactNode(val, k)
		}
	case []any:
		for _, item := range node {
			redactNode(item, parentKey)
		}
	}
}

func isSensitiveLeaf(parentKey, key string, val any) bool {
	s, isStr := val.(string)
	if isStr && s == "" {
		return false
	}
	switch key {
	case "token", "secret", "bootstraptoken", "aescbcencryptionsecret", "secretboxencryptionsecret", "privatekey", "password":
		return isStr
	case "key":
		if !isStr {
			return false
		}
		switch parentKey {
		case "ca", "aggregatorca", "serviceaccount", "os", "etcd", "k8s", "tls":
			return true
		}
		return looksLikePEMPrivateKey(s)
	}
	if isStr && looksLikePEMPrivateKey(s) {
		return true
	}
	return false
}

func hasIssuingKey(v any, parentKey string) bool {
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			lk := strings.ToLower(k)
			lp := strings.ToLower(parentKey)
			if s, ok := val.(string); ok && s != "" && s != redactedPlaceholder {
				if lk == "key" {
					switch lp {
					case "ca", "aggregatorca", "serviceaccount", "os", "etcd", "k8s":
						return true
					}
				}
				if looksLikePEMPrivateKey(s) {
					return true
				}
			}
			if hasIssuingKey(val, k) {
				return true
			}
		}
	case []any:
		for _, item := range node {
			if hasIssuingKey(item, parentKey) {
				return true
			}
		}
	}
	return false
}

func looksLikePEMPrivateKey(s string) bool {
	if strings.Contains(s, "PRIVATE KEY") {
		return true
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err == nil && bytes.Contains(decoded, []byte("PRIVATE KEY")) {
		return true
	}
	return false
}
