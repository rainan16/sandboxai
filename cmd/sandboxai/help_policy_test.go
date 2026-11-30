package main

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/rainan16/sandboxai/internal/policy"
)

// The help is the only policy file reference an agent inside the sandbox
// can read (the guide is on the host), so it must name every key (G10).
func TestHelpListsPolicyKeys(t *testing.T) {
	var b bytes.Buffer
	usage(&b)
	help := b.String()
	for _, k := range jsonKeys(reflect.TypeOf(policy.Policy{}), "") {
		if !strings.Contains(help, k) {
			t.Errorf("help does not name policy key %q", k)
		}
	}
}

func jsonKeys(t reflect.Type, prefix string) []string {
	var out []string
	for i := range t.NumField() {
		f := t.Field(i)
		tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if tag == "" || tag == "-" {
			continue
		}
		if f.Type == reflect.TypeOf(policy.Network{}) {
			out = append(out, jsonKeys(f.Type, prefix+tag+".")...)
			continue
		}
		out = append(out, prefix+tag)
	}
	return out
}
