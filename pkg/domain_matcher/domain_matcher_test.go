package domainmatcher

import (
	"bytes"
	"strings"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/dnsmsg"
	"github.com/stretchr/testify/require"
)

func newTestName(t *testing.T, domain string) dnsmsg.Name {
	n := dnsmsg.NewName()
	t.Cleanup(func() {
		dnsmsg.ReleaseName(n)
	})
	err := n.Parse(domain)
	require.NoError(t, err)
	n.ToLower()
	return *n
}

func TestMatcher(t *testing.T) {
	l := NewLoader()
	rules := []string{
		"google.com",
		"full:maps.google.com",
		"regexp:^ads\\..*$",
		".",
	}
	for _, r := range rules {
		err := l.Add([]byte(r))
		require.NoError(t, err)
	}

	m, err := l.Compile()
	require.NoError(t, err)
	require.Equal(t, 4, m.Len())

	testCases := []struct {
		domain  string
		matched bool
	}{
		{"google.com", true},
		{"www.google.com", true},
		{"maps.google.com", true},
		{"ads.google.com", true},
		{"analytics.google.com", true},
		{"example.com", true},
		{"ads.example.com", true},
	}

	for _, tc := range testCases {
		t.Run(tc.domain, func(t *testing.T) {
			name := newTestName(t, tc.domain)
			matched := m.Match(name)
			require.Equal(t, tc.matched, matched)
		})
	}
}

func TestFullDomain(t *testing.T) {
	l := NewLoader()
	err := l.Add([]byte("full:google.com"))
	require.NoError(t, err)

	m, err := l.Compile()
	require.NoError(t, err)

	require.True(t, m.Match(newTestName(t, "google.com")))
	require.False(t, m.Match(newTestName(t, "www.google.com")))
}

func TestDomain(t *testing.T) {
	l := NewLoader()
	err := l.Add([]byte("domain:google.com"))
	require.NoError(t, err)

	m, err := l.Compile()
	require.NoError(t, err)

	require.True(t, m.Match(newTestName(t, "google.com")))
	require.True(t, m.Match(newTestName(t, "www.google.com")))
	require.True(t, m.Match(newTestName(t, "a.b.c.google.com")))
	require.False(t, m.Match(newTestName(t, "google.com.cn")))
}

func TestRegexp(t *testing.T) {
	l := NewLoader()
	err := l.Add([]byte("regexp:^(.+\\.)*google\\.com$"))
	require.NoError(t, err)

	m, err := l.Compile()
	require.NoError(t, err)

	require.True(t, m.Match(newTestName(t, "google.com")))
	require.True(t, m.Match(newTestName(t, "www.google.com")))
	require.False(t, m.Match(newTestName(t, "google.com.cn")))
}

func TestLoadRulesFromReader(t *testing.T) {
	l := NewLoader()
	rules := `
# comment
google.com
full:maps.google.com

regexp:^ads\..*$
`
	err := l.LoadRulesFromReader(strings.NewReader(rules))
	require.NoError(t, err)

	m, err := l.Compile()
	require.NoError(t, err)
	require.Equal(t, 3, m.Len())
}

func TestSerialize(t *testing.T) {
	l := NewLoader()
	rules := []string{
		"google.com",
		"full:maps.google.com",
		"regexp:^ads\\..*$",
		"example.com",
		"full:www.example.com",
		"domain:net",
		"full:org",
	}
	for _, r := range rules {
		err := l.Add([]byte(r))
		require.NoError(t, err)
	}
	m, err := l.Compile()
	require.NoError(t, err)

	var buf bytes.Buffer
	err = m.Serialize(&buf)
	require.NoError(t, err)

	deserializedMatcher, err := Deserialize(&buf)
	require.NoError(t, err)

	require.Equal(t, m.Len(), deserializedMatcher.Len())

	testCases := []struct {
		domain  string
		matched bool
	}{
		{"google.com", true},
		{"www.google.com", true},
		{"maps.google.com", true},
		{"ads.google.com", true},
		{"analytics.google.com", true},
		{"example.com", true},
		{"www.example.com", true},
		{"sub.example.com", true},
		{"net", true},
		{"domain.net", true},
		{"org", true},
		{"sub.org", false},
		{"unmatched.com", false},
	}

	for _, tc := range testCases {
		t.Run(tc.domain, func(t *testing.T) {
			name := newTestName(t, tc.domain)
			matched := deserializedMatcher.Match(name)
			require.Equal(t, tc.matched, matched, "domain %s", tc.domain)
		})
	}
}

func TestEmptyMatcher(t *testing.T) {
	l := NewLoader()
	m, err := l.Compile()
	require.NoError(t, err)
	require.False(t, m.Match(newTestName(t, "google.com")))
}

func TestRootMatch(t *testing.T) {
	l := NewLoader()
	err := l.Add([]byte("."))
	require.NoError(t, err)

	m, err := l.Compile()
	require.NoError(t, err)

	require.True(t, m.Match(newTestName(t, "google.com")))
	require.True(t, m.Match(newTestName(t, "example.com")))
	require.True(t, m.Match(newTestName(t, "anything")))
}