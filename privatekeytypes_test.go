package certutils

import (
	. "gopkg.in/check.v1"
)

type PrivateKeyTypeSuite struct{}

var _ = Suite(&PrivateKeyTypeSuite{})

// The type of each key GeneratePrivateKey generates is found to be the type it was generated as.
func (s *PrivateKeyTypeSuite) TestGetPrivateKeyType(c *C) {
	for _, keyType := range []PrivateKeyType{PrivateKeyTypeRsa2048, PrivateKeyTypeRsa3076, PrivateKeyTypeRsa4096,
		PrivateKeyTypeEcp256, PrivateKeyTypeEcp384, PrivateKeyTypeEcp521} {
		key, err := GeneratePrivateKey(keyType)
		c.Assert(err, IsNil, Commentf("%s", keyType))
		found, err := GetPrivateKeyType(key)
		c.Assert(err, IsNil, Commentf("%s", keyType))
		c.Check(found, Equals, keyType)
	}
}
