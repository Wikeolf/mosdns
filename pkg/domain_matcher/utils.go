// This file contains utility functions used by other parts of the domainmatcher package.

package domainmatcher

import "math"

// append32bs appends a byte slice or string `d` to a byte slice `s` and returns
// a `segAddr` representing the appended data's location within the new slice.
// It ensures that the resulting slice length does not exceed `math.MaxInt32`.
//
// This is used during the compilation and serialization process to build the
// `labels` slice while tracking the location of each label.
//
// Returns:
//   - `segAddr`: The address of the appended data in the returned slice.
//   - `[]byte`: The new, combined byte slice.
//   - `bool`: True if the append was successful, false if it would overflow.
func append32bs[T []byte | string](s []byte, d T) (segAddr, []byte, bool) {
	if t := len(s) + len(d); t > math.MaxInt32 || t < 0 {
		return segAddr{}, s, false
	}
	sa := segAddr{
		off: int32(len(s)),
		l:   int32(len(d)),
	}
	s = append(s, d...)
	return sa, s, true
}

// validSegAddr checks if a `segAddr` is valid within a target slice of a given
// length. It ensures that the offset, length, and resulting end point are all
// within the valid bounds `[0, targetLen]`.
//
// This is used during deserialization to validate the integrity of the data
// structure and prevent out-of-bounds access.
func validSegAddr(sa segAddr, targetLen int32) bool {
	end := sa.off + sa.l
	invalid := sa.off < 0 || sa.off > targetLen || sa.l < 0 ||
		end < 0 || end > targetLen
	return !invalid
}