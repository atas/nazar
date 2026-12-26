package yamlnode

import (
	"errors"
	"io"
	"testing"

	yaml "go.yaml.in/yaml/v3"
)

func TestNodes(t *testing.T) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte("a: 1\n[x]: 2\nb:\nc: [3]\n"), &doc); err != nil {
		t.Fatal(err)
	}
	m := doc.Content[0]
	if Index(m, "a") != 0 || Index(m, "b") != 4 || Index(m, "x") != -1 || Index(m, "") != -1 {
		t.Fatalf("Index: a %d, b %d, x %d, empty %d", Index(m, "a"), Index(m, "b"), Index(m, "x"), Index(m, ""))
	}
	if Index(nil, "a") != -1 || Index(Value(m, "c"), "3") != -1 || Value(nil, "a") != nil || Value(m, "nope") != nil {
		t.Fatal("a nil node, a sequence and a missing key have no value")
	}
	if v := Value(m, "a"); v == nil || v.Value != "1" || IsNull(v) {
		t.Fatalf("Value(a) = %+v", v)
	}
	b := Value(m, "b")
	if !IsNull(b) {
		t.Fatalf("b is null: %+v", b)
	}
	Become(b, yaml.SequenceNode)
	if IsNull(b) || b.Kind != yaml.SequenceNode || b.Tag != "" || b.Value != "" {
		t.Fatalf("Become: %+v", b)
	}
}

func TestOne(t *testing.T) {
	doc, second, err := One([]byte("a: 1\n"))
	if err != nil || second != nil || doc == nil || doc.Kind != yaml.DocumentNode {
		t.Fatalf("one document: %v %v %v", doc, second, err)
	}
	if doc, _, err := One(nil); doc != nil || !errors.Is(err, io.EOF) {
		t.Fatalf("no document: %v %v", doc, err)
	}
	if doc, _, err := One([]byte("a: [\n")); doc != nil || err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("a first document that is not YAML: %v %v", doc, err)
	}
	doc, second, err = One([]byte("a: 1\n---\nb: 2\n"))
	if !errors.Is(err, ErrSecond) || doc == nil || second == nil || second.Line != 2 {
		t.Fatalf("two documents: %v %v %v", doc, second, err)
	}
	doc, second, err = One([]byte("a: 1\n---\nb: [\n"))
	if doc == nil || second != nil || err == nil || errors.Is(err, ErrSecond) {
		t.Fatalf("one document, then what is not YAML: %v %v %v", doc, second, err)
	}
}
