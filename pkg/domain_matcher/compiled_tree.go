// This file defines the compiled, immutable tree structure.
//
// The `compiledTree` is a highly optimized representation of the domain trie,
// designed for fast, cache-friendly lookups. It flattens the tree structure
// into a set of slices, which allows for efficient matching using binary search
// instead of map lookups. This is the core of the high-performance matching engine.

package domainmatcher

import (
	"bytes"
	"errors"
	"math"
	"slices"

	"github.com/IrineSistiana/mosdns/v5/pkg/dnsmsg"
)

var (
	errLabelSectionOverflowed = errors.New("label section overflowed")
	errIndexSectionOverflowed = errors.New("index section overflowed")
)

// segAddr represents the address of a segment within a slice, defined by an
// offset and length. This is used to point to child nodes or labels.
type segAddr struct {
	off, l int32
}

// compiledNode represents a node in the immutable, compiled tree.
// It contains information about the node's data and a pointer (`childIdxSeg`)
// to a segment in the `idxNodes` slice that holds its children.
type compiledNode struct {
	childIdxSeg segAddr // Address of the children segment in `idxNodes`.
	dataOff     int64   // Data offset associated with this node.
	stat        uint8   // Status flags (e.g., hasData, inherit).
}

const (
	statHasData uint8 = 1      // Flag indicating the node represents a rule.
	statInherit uint8 = 1 << 1 // Flag indicating the rule allows subdomain matching.
)

// idxNode represents an entry in the index slice (`idxNodes`).
// It connects a parent `compiledNode` to a child `compiledNode` via a label.
type idxNode struct {
	labelSeg segAddr // Address of the label segment in the `labels` slice.
	childIdx int32   // Index of the child node in the `nodes` slice.
}

// compiledTree is the immutable, optimized data structure for domain matching.
// It consists of three main slices that work together to represent the trie:
//
// - `nodes`: A slice of `compiledNode`s, representing the nodes of the trie.
// - `idxNodes`: An index that maps parent nodes to child nodes via labels.
//   This slice is sorted by label for each parent's children, enabling binary search.
// - `labels`: A byte slice containing all unique domain labels. `idxNode`s and
//   `compiledNode`s point to segments within this slice.
//
// This flattened structure is designed for cache-friendliness and fast lookups.
type compiledTree struct {
	nodes    []compiledNode
	idxNodes []idxNode
	labels   []byte
}

// Compile converts the mutable `tree` into an immutable, optimized `compiledTree`.
// This is the central step in preparing the matcher for high-performance lookups.
func (t *tree) Compile() (*compiledTree, error) {
	e := new(compiledTree)
	e.nodes = make([]compiledNode, t.assignedIdx+1)

	// First, populate the `nodes` slice from the mutable tree.
	e.compileNodes(&t.root)

	// Second, build the `idxNodes` and `labels` slices, which create the
	// searchable index.
	labelCache := make(map[string]segAddr)
	err := e.buildIdx(&t.root, labelCache)
	if err != nil {
		return nil, err
	}
	return e, nil
}

// compileNodes recursively traverses the mutable `tree` and populates the
// `nodes` slice of the `compiledTree`. It copies node metadata like data
// presence and inheritance flags.
func (e *compiledTree) compileNodes(n *node) {
	cn := &e.nodes[n.idx]
	if n.hasData {
		cn.stat |= statHasData
		cn.dataOff = n.dataOff
		if n.inherit {
			cn.stat |= statInherit
		}
	}

	for _, child := range n.children {
		e.compileNodes(child)
	}
}

// buildIdx constructs the `idxNodes` and `labels` slices, which form the core
// of the searchable index. It recursively traverses the tree and, for each node,
// creates an entry in `idxNodes` for each of its children.
//
// A critical step in this function is sorting the children of each node by their
// label. This sorted order is what allows the `Match` function to use a fast
// binary search algorithm.
func (e *compiledTree) buildIdx(n *node, labelCache map[string]segAddr) error {
	cn := &e.nodes[n.idx]

	if t := len(e.idxNodes) + len(n.children); t > math.MaxInt32 || t < 0 {
		return errIndexSectionOverflowed
	}

	// Define the segment in `idxNodes` that will store this node's children.
	cn.childIdxSeg = segAddr{off: int32(len(e.idxNodes)), l: int32(len(n.children))}
	for label, child := range n.children {
		var ie idxNode
		ie.childIdx = child.idx

		// Reuse existing labels from the cache to keep the `labels` slice compact.
		var ok bool
		if ie.labelSeg, ok = labelCache[label]; !ok {
			ie.labelSeg, e.labels, ok = append32bs(e.labels, label)
			if !ok {
				return errLabelSectionOverflowed
			}
			labelCache[label] = ie.labelSeg
		}
		e.idxNodes = append(e.idxNodes, ie)
	}
	// Sort the children's index entries by label. This is essential for binary search.
	slices.SortFunc(seg(e.idxNodes, cn.childIdxSeg), func(a, b idxNode) int {
		return bytes.Compare(seg(e.labels, a.labelSeg), seg(e.labels, b.labelSeg))
	})

	// Recurse to build the index for all child nodes.
	for _, child := range n.children {
		err := e.buildIdx(child, labelCache)
		if err != nil {
			return err
		}
	}
	return nil
}

// seg safely slices a slice `s` using a `segAddr`. Returns nil if the offset is negative.
func seg[T any](s []T, idx segAddr) []T {
	if idx.off < 0 {
		return nil
	}
	return s[idx.off : idx.off+idx.l]
}

// Match performs a lookup in the compiled tree for a given domain name.
// It traverses the trie by performing a binary search for each label of the
// domain, starting from the Top-Level Domain (TLD).
//
// The function distinguishes between two types of matches:
//  1. Inherited match (`domain` type): Matches the domain and any of its subdomains.
//     The function will return the data of the deepest matching node with the
//     `inherit` flag set.
//  2. Full match (`full` type): Matches only the exact domain. This type of match
//     is only returned if no inherited match is found at a deeper level.
//
// Return values:
//   - `dataOff`: The data offset associated with the matched rule.
//   - `lvl`: The level of the match.
//     - `-2`: No match found.
//     - `-1`: Matched the root node (e.g., a rule for `.` or `*`).
//     - `>= 0`: The index of the domain label that matched (0 is the TLD).
func (e *compiledTree) Match(n dnsmsg.Name) (dataOff int64, lvl int) {
	lvl = -2 // Default to "no match".
	if len(e.nodes) == 0 { // empty tree
		return
	}

	// Variables to track the last "full match" found.
	var fm bool
	var fmOff int64
	var fmLvl int

	// Start at the root node.
	curNode := e.nodes[0]
	if curNode.stat&statHasData > 0 {
		if curNode.stat&statInherit > 0 {
			// Found an inherited match at the root.
			dataOff = curNode.dataOff
			lvl = -1
		} else {
			// Found a full match at the root.
			fm = true
			fmOff = curNode.dataOff
			fmLvl = -1
		}
	}

	labels := n.Labels()
	// Iterate through labels from right to left (TLD to subdomain).
	for i := range labels {
		label := labels[len(labels)-1-i]
		// Reset full match status for the new level.
		fm = false
		fmOff = 0
		fmLvl = 0

		// Get the children of the current node and perform a binary search.
		idxSeg := seg(e.idxNodes, curNode.childIdxSeg)
		elemIdx, found := e.binarySearchIdx(idxSeg, label)
		if !found {
			// No matching child found, so no further matches are possible.
			return
		}

		// Move to the matched child node.
		childIdx := idxSeg[elemIdx].childIdx
		curNode = e.nodes[childIdx]
		if curNode.stat&statHasData > 0 {
			if curNode.stat&statInherit > 0 {
				// Found an inherited match. This is the best match so far.
				dataOff = curNode.dataOff
				lvl = i
			} else {
				// Found a full match. Store it in case there are no deeper inherited matches.
				fm = true
				fmOff = curNode.dataOff
				fmLvl = i
			}
		}
	}

	// If the deepest match was a "full match", return it.
	// Otherwise, the last "inherited match" is returned.
	if fm {
		return fmOff, fmLvl
	}
	return
}

// Len returns the total number of rules (nodes with data) in the compiled tree.
// Note: This operation is O(n) as it iterates through all nodes.
func (e *compiledTree) Len() int {
	s := 0
	for i := range e.nodes {
		if e.nodes[i].stat&statHasData > 0 {
			s++
		}
	}
	return s
}

// binarySearchIdx performs a binary search on a slice of `idxNode`s to find a
// matching label. It is a modified version of `slices.BinarySearch`.
//
// It returns the index of the target if found, otherwise it returns -1.
func (e *compiledTree) binarySearchIdx(s []idxNode, target []byte) (int, bool) {
	return slices.BinarySearchFunc(s, target, func(elem idxNode, target []byte) int {
		return bytes.Compare(seg(e.labels, elem.labelSeg), target)
	})
}