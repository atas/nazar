// Package yamlnode holds the steps on a yaml.Node that the config editor
// and the kubeconfig editor share.
package yamlnode

import (
	"bytes"
	"errors"
	"io"

	yaml "go.yaml.in/yaml/v3"
)

// ErrSecond is One's error for data that holds a second document.
var ErrSecond = errors.New("yamlnode: more than one YAML document")

// One decodes data as exactly one YAML document. doc is nil when the first
// document does not decode: err is io.EOF for data that holds none, else
// the decoder's. With doc set, err is ErrSecond and second that document
// when there is another, or the decoder's when what follows is not YAML.
func One(data []byte) (doc, second *yaml.Node, err error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	doc, second = new(yaml.Node), new(yaml.Node)
	if err := dec.Decode(doc); err != nil {
		return nil, nil, err
	}
	switch err := dec.Decode(second); {
	case err == nil:
		return doc, second, ErrSecond
	case !errors.Is(err, io.EOF):
		return doc, nil, err
	}
	return doc, nil, nil
}

// Index is the position in m.Content of the scalar key of mapping m (its
// value is the next node), or -1: also when m is nil or not a mapping.
func Index(m *yaml.Node, key string) int {
	if m == nil || m.Kind != yaml.MappingNode {
		return -1
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Kind == yaml.ScalarNode && m.Content[i].Value == key {
			return i
		}
	}
	return -1
}

// Value is the value node of key in mapping m, or nil.
func Value(m *yaml.Node, key string) *yaml.Node {
	if i := Index(m, key); i >= 0 {
		return m.Content[i+1]
	}
	return nil
}

// IsNull reports whether n is a null: `key:`, `key: null` or `key: ~`.
func IsNull(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.Tag == "!!null" }

// Become turns n, a null, into an empty mapping or sequence in place.
func Become(n *yaml.Node, kind yaml.Kind) {
	n.Kind, n.Tag, n.Value, n.Style = kind, "", "", 0
}
