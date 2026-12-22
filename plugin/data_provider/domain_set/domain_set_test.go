package domain_set

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/coremain"
)

// The read-only provider still supports inline expressions, files, and references
// to other static domain_set providers, without learning runtime domains.
func TestStaticDomainSet(t *testing.T) {
	file := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(file, []byte("# Static domains\nfull:file.example\ndomain:suffix.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	nested, err := NewDomainSet(nil, &Args{Exps: []string{"full:nested.example"}})
	if err != nil {
		t.Fatal(err)
	}
	m := coremain.NewTestMosdnsWithPlugins(map[string]any{"nested": nested})
	ds, err := NewDomainSet(coremain.NewBP("static", m), &Args{
		Exps:  []string{"full:inline.example"},
		Files: []string{file},
		Sets:  []string{"nested"},
	})
	if err != nil {
		t.Fatal(err)
	}
	matcher := ds.GetDomainMatcher()
	for _, tc := range []struct {
		domain string
		want   bool
	}{
		{"inline.example", true},
		{"file.example", true},
		{"suffix.example", true},
		{"sub.suffix.example", true},
		{"nested.example", true},
		{"sub.inline.example", false},
		{"sub.file.example", false},
		{"sub.nested.example", false},
		{"unknown.example", false},
	} {
		if _, got := matcher.Match(tc.domain); got != tc.want {
			t.Errorf("Match(%q) = %v, want %v", tc.domain, got, tc.want)
		}
	}
}
