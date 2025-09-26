// Package dnsmsg provides a minimal implementation of the dnsmsg.Name type,
// originally from the mosproxy project. This is a partial reimplementation
// focused on providing the necessary functionality for the domain_matcher.
package dnsmsg

import (
	"bytes"
	"errors"
	"strings"
	"sync"
)

var (
	errInvalidDomainName = errors.New("invalid domain name")
	errLabelTooLong      = errors.New("label too long")
)

var namePool = sync.Pool{
	New: func() interface{} {
		return &Name{
			buf: make([]byte, 0, 255),
		}
	},
}

// NewName retrieves a new Name object from the pool.
func NewName() *Name {
	return namePool.Get().(*Name)
}

// ReleaseName returns a Name object to the pool for reuse.
func ReleaseName(n *Name) {
	n.buf = n.buf[:0]
	n.labels = n.labels[:0]
	namePool.Put(n)
}

// Name represents a domain name. It stores the name as a raw byte buffer
// and a slice of labels pointing to the buffer's contents. This design
// avoids allocations when processing labels.
type Name struct {
	buf    []byte
	labels [][]byte
}

// Parse converts a string into a Name object. It splits the string into
// labels and stores them in the Name's internal buffer.
func (n *Name) Parse(s string) error {
	if len(s) > 255 {
		return errInvalidDomainName
	}
	n.buf = n.buf[:0]
	n.labels = n.labels[:0]

	if s == "." {
		n.buf = append(n.buf, '.')
		return nil
	}

	n.buf = append(n.buf, s...)

	start := 0
	for i, b := range n.buf {
		if b == '.' {
			if i-start > 63 {
				return errLabelTooLong
			}
			n.labels = append(n.labels, n.buf[start:i])
			start = i + 1
		}
	}
	if start < len(n.buf) {
		if len(n.buf)-start > 63 {
			return errLabelTooLong
		}
		n.labels = append(n.labels, n.buf[start:])
	}
	return nil
}

// ToLower converts all characters in the Name to lower case.
func (n *Name) ToLower() {
	for i, b := range n.buf {
		if b >= 'A' && b <= 'Z' {
			n.buf[i] = b + 32
		}
	}
}

// Labels returns a slice of byte slices, where each slice is a label
// of the domain name.
func (n *Name) Labels() [][]byte {
	return n.labels
}

// AppendReadableTo appends the human-readable string representation of the
// Name to a byte slice.
func (n *Name) AppendReadableTo(b []byte) []byte {
	return append(b, n.buf...)
}

// String returns the string representation of the Name.
func (n *Name) String() string {
	return string(n.buf)
}

// IsRoot returns true if the name is the root domain ".".
func (n *Name) IsRoot() bool {
	return len(n.buf) == 1 && n.buf[0] == '.'
}

// Equal checks if two Names are equal.
func (n *Name) Equal(other *Name) bool {
	return bytes.Equal(n.buf, other.buf)
}

// Split splits a domain name string into labels. It's a helper function
// for contexts where a Name object is not available.
func Split(s string) [][]byte {
	if s == "." {
		return [][]byte{{}}
	}
	parts := strings.Split(s, ".")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	labels := make([][]byte, len(parts))
	for i, p := range parts {
		labels[i] = []byte(p)
	}
	return labels
}