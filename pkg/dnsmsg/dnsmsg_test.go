package dnsmsg

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestName(t *testing.T) {
	n := NewName()
	defer ReleaseName(n)

	err := n.Parse("www.google.com")
	require.NoError(t, err)

	require.Equal(t, "www.google.com", n.String())
	require.Equal(t, [][]byte{[]byte("www"), []byte("google"), []byte("com")}, n.Labels())

	n.ToLower()
	require.Equal(t, "www.google.com", n.String())

	err = n.Parse("WWW.GOOGLE.COM")
	require.NoError(t, err)
	n.ToLower()
	require.Equal(t, "www.google.com", n.String())

	b := make([]byte, 0, 100)
	b = n.AppendReadableTo(b)
	require.Equal(t, "www.google.com", string(b))

	other := NewName()
	defer ReleaseName(other)
	err = other.Parse("www.google.com")
	require.NoError(t, err)
	require.True(t, n.Equal(other))
}

func TestName_Root(t *testing.T) {
	n := NewName()
	defer ReleaseName(n)

	err := n.Parse(".")
	require.NoError(t, err)
	require.True(t, n.IsRoot())
	require.Equal(t, ".", n.String())
	require.Equal(t, [][]byte{}, n.Labels())
}

func TestName_ParseErrors(t *testing.T) {
	n := NewName()
	defer ReleaseName(n)

	// Too long domain name
	longDomain := make([]byte, 256)
	for i := range longDomain {
		longDomain[i] = 'a'
	}
	err := n.Parse(string(longDomain))
	require.Error(t, err)

	// Too long label
	longLabelDomain := "a"
	for i := 0; i < 64; i++ {
		longLabelDomain += "a"
	}
	longLabelDomain += ".com"
	err = n.Parse(longLabelDomain)
	require.Error(t, err)
}

func TestSplit(t *testing.T) {
	labels := Split("www.google.com")
	require.Equal(t, [][]byte{[]byte("www"), []byte("google"), []byte("com")}, labels)

	labels = Split("google.com.")
	require.Equal(t, [][]byte{[]byte("google"), []byte("com")}, labels)

	labels = Split(".")
	require.Equal(t, [][]byte{{}}, labels)
}