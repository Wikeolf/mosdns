// Package domainmatcher provides a high-performance domain matching engine.
//
// The core of this package is an immutable, compiled tree structure that allows for
// fast and cache-friendly domain lookups. The matching process is designed to be
// highly efficient, making it suitable for performance-critical applications.
//
// # Architecture
//
// The package follows a two-stage process for building and using the matcher:
//
// 1. Loading and Building: The `Loader` is used to parse rules from various
// sources. It constructs a mutable `tree` (a standard trie) which is easy to
// build and modify. This `tree` is an intermediate representation.
//
// 2. Compilation: Once all rules are loaded, the `Loader` compiles the mutable
// `tree` into a `compiledTree`. This is a highly optimized, immutable data
// structure where the tree is flattened into a set of slices. This design ensures
// cache-friendly, high-performance lookups using a binary search algorithm.
//
// 3. Matching: The `Matcher` uses the `compiledTree` to perform lookups. It also
// handles regexp-based rules separately.
//
// # Serialization
//
// The `Matcher`, including its `compiledTree` and regular expressions, can be
// serialized to a compressed binary format. This allows the optimized data
// structure to be persisted and loaded without the need to rebuild it from the
// original rules, which is crucial for fast startup times.
package domainmatcher

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"regexp"

	"github.com/IrineSistiana/mosdns/v5/pkg/dnsmsg"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
)

// Loader is responsible for parsing rules and building a Matcher.
// It constructs a mutable tree and a list of regular expressions from the
// provided rules. Once all rules are processed, it compiles the tree into an
// optimized, immutable format for high-performance matching.
type Loader struct {
	tree *tree              // The mutable tree used to build the domain hierarchy.
	re   []*regexp.Regexp   // A list of regular expressions for regexp-based matching.
	dup  map[string]struct{} // A map to track and prevent duplicate regexp rules.
}

// NewLoader creates and initializes a new Loader.
func NewLoader() *Loader {
	return &Loader{
		tree: newTree(),
		re:   make([]*regexp.Regexp, 0),
		dup:  make(map[string]struct{}),
	}
}

// Add parses and adds a single rule to the loader.
//
// The rule format is `<type>:<expression>`, where `<type>` can be one of the following:
//   - `domain`: Matches a domain and all its subdomains. This is the default type if
//     the prefix is omitted. For example, `google.com` matches `google.com`,
//     `www.google.com`, and `any.thing.google.com`.
//   - `full`: Matches only the exact domain name. For example, `full:google.com`
//     matches `google.com` but not `www.google.com`.
//   - `regexp`: Matches a domain against a regular expression. The expression is
//     matched against a non-fully-qualified, lower-case domain name.
//
// Examples:
//   - `google.com` (equivalent to `domain:google.com`)
//   - `full:www.google.com`
//   - `regexp:^ads\..*`
func (l *Loader) Add(rule []byte) error {
	var (
		typ []byte
		exp []byte
	)
	if i := bytes.IndexByte(rule, ':'); i >= 0 {
		typ = rule[:i]
		exp = rule[i+1:]
	} else {
		exp = rule
	}

	switch string(typ) {
	case "", "domain", "full":
		n := dnsmsg.NewName()
		defer dnsmsg.ReleaseName(n)
		err := n.Parse(string(exp))
		if err != nil {
			return err
		}
		n.ToLower()

		if string(typ) == "full" {
			err = l.tree.Add(*n, 0, false)
		} else {
			err = l.tree.Add(*n, 0, true)
		}
		return err
	case "regexp":
		_, dup := l.dup[string(exp)]
		if dup {
			return nil
		}
		expr := string(exp)
		r, err := regexp.Compile(expr)
		if err != nil {
			return err
		}
		l.dup[expr] = struct{}{}
		l.re = append(l.re, r)
		return nil
	default:
		return fmt.Errorf("invalid rule type [%s]", typ)
	}
}

// LoadRulesFromReader reads rules from an io.Reader line by line.
// It ignores empty lines and comments (lines starting with '#').
func (l *Loader) LoadRulesFromReader(r io.Reader) error {
	s := bufio.NewScanner(r)
	line := 0
	for s.Scan() {
		line++
		b := s.Bytes()
		if i := bytes.IndexByte(b, '#'); i >= 0 {
			b = b[:i]
		}
		b = bytes.TrimSpace(b)
		if len(b) == 0 {
			continue
		}
		err := l.Add(b)
		if err != nil {
			return fmt.Errorf("invalid rule at #%d, %w", line, err)
		}
	}
	return s.Err()
}

// Compile finalizes the loading process and produces an immutable Matcher.
// It compiles the internal mutable tree into a highly optimized compiledTree
// and combines it with the regular expression rules.
func (l *Loader) Compile() (*Matcher, error) {
	m := new(Matcher)
	ct, err := l.tree.Compile()
	if err != nil {
		return nil, err
	}
	m.ct = ct
	m.re = append(m.re, l.re...)
	return m, nil
}

// Matcher is the final, immutable engine that performs domain matching.
// It contains the compiled tree for domain/full matches and a list of regular
// expressions for regexp matches.
type Matcher struct {
	ct *compiledTree
	re []*regexp.Regexp
}

// Len returns the total number of rules in the matcher.
// This includes rules in the compiled tree and regular expression rules.
func (m *Matcher) Len() int {
	l := 0
	if m.ct != nil {
		l += m.ct.Len()
	}
	l += len(m.re)
	return l
}

// Match checks if a given domain name matches any of the rules in the matcher.
// It first checks against the highly-optimized compiled tree. If no match is
// found, it proceeds to check against the regular expression rules.
func (m *Matcher) Match(name dnsmsg.Name) bool {
	if m.ct != nil {
		if _, lvl := m.ct.Match(name); lvl > -2 {
			return true
		}
	}

	if len(m.re) > 0 {
		buf := pool.GetBuf(1024)
		defer pool.ReleaseBuf(buf)

		// Regular expressions are matched against the non-fully-qualified,
		// lower-case representation of the domain name.
		b := name.AppendReadableTo((*buf)[:0])
		for _, exp := range m.re {
			if exp.Match(b) {
				return true
			}
		}
	}
	return false
}