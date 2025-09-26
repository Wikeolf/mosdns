// This file defines the mutable tree structure used for building the domain
// matching rules. This tree is an intermediate representation that is optimized
// for ease of construction, not for performance. It is later compiled into a
// more efficient, immutable format.

package domainmatcher

import (
	"errors"
	"math"

	"github.com/IrineSistiana/mosdns/v5/pkg/dnsmsg"
)

var (
	errTooManyNodes = errors.New("too many nodes")
)

// tree is a mutable trie used for building the domain matching rules.
// It serves as an intermediate representation that is easy to build and modify.
// Once all rules are added, this tree is compiled into a more efficient,
// immutable format (`compiledTree`) for fast lookups.
type tree struct {
	root        node
	assignedIdx int32
}

// newTree creates and initializes a new tree.
func newTree() *tree {
	return &tree{}
}

// Add inserts a domain into the tree.
// The domain is added label by label in reverse order (from TLD to the left).
// `inherit` determines the matching behavior:
//   - `true` (`domain` type): Matches the domain and all its subdomains.
//   - `false` (`full` type): Matches only the exact domain.
func (t *tree) Add(name dnsmsg.Name, dataOff int64, inherit bool) error {
	labels := name.Labels()
	curNode := &t.root
	for i := len(labels) - 1; i >= 0; i-- {
		label := labels[i]
		child, ok := curNode.children[string(label)]
		if !ok {
			var err error
			child, err = t.newNode()
			if err != nil {
				return err
			}
			if curNode.children == nil {
				curNode.children = make(map[string]*node)
			}
			curNode.children[string(label)] = child
		}
		curNode = child
	}
	curNode.hasData = true
	curNode.inherit = inherit
	curNode.dataOff = dataOff
	return nil
}

// newNode creates a new node with a unique index.
func (t *tree) newNode() (*node, error) {
	if t.assignedIdx >= math.MaxInt32-1 {
		return nil, errTooManyNodes
	}
	t.assignedIdx++
	n := &node{
		idx: t.assignedIdx,
	}
	return n, nil
}

// node represents a single label in the domain trie.
// Each node can have multiple children, corresponding to the next labels in a domain.
type node struct {
	idx int32 // A unique identifier for the node.

	hasData bool  // True if this node represents the end of a rule.
	inherit bool  // True if the rule allows subdomain matching.
	dataOff int64 // Associated data offset.

	// children is a map of domain labels to child nodes. Using a map makes it
	// easy to add new nodes but is less performant for lookups compared to the
	// compiled tree's slice-based approach.
	children map[string]*node
}