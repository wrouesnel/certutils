package certutils

import (
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"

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

// An empty key type generates a key of the default type, which is P-384.
func (s *PrivateKeyTypeSuite) TestGenerateDefaultPrivateKeyType(c *C) {
	c.Check(DefaultPrivateKeyType, Equals, PrivateKeyTypeEcp384)
	key, err := GeneratePrivateKey("")
	c.Assert(err, IsNil)
	found, err := GetPrivateKeyType(key)
	c.Assert(err, IsNil)
	c.Check(found, Equals, DefaultPrivateKeyType)
}

// PrivateKeyTypeRsa3072 and the string "rsa3072" are aliases of the misspelled rsa3076, and make 3072-bit keys.
func (s *PrivateKeyTypeSuite) TestRsa3072Alias(c *C) {
	c.Check(PrivateKeyTypeRsa3072, Equals, PrivateKeyTypeRsa3076)
	parsed, err := ParsePrivateKeyType("rsa3072")
	c.Assert(err, IsNil)
	c.Check(parsed, Equals, PrivateKeyTypeRsa3072)
	c.Check(PrivateKeyType("rsa3072").IsValid(), Equals, true)
	key, err := GeneratePrivateKey("rsa3072")
	c.Assert(err, IsNil)
	c.Check(key.(*rsa.PrivateKey).N.BitLen(), Equals, 3072)
	found, err := GetPrivateKeyType(key)
	c.Assert(err, IsNil)
	c.Check(found, Equals, PrivateKeyTypeRsa3072)
}

// Authorities sign requests of keys of other types than their own.
func (s *PrivateKeyTypeSuite) TestSignOtherKeyTypes(c *C) {
	authorityKey, err := GeneratePrivateKey(PrivateKeyTypeEcp256)
	c.Assert(err, IsNil)
	csr, err := GenerateCSR(pkix.Name{CommonName: "Authority"}, CSRParameters{KeyUsage: x509.KeyUsageCertSign, IsCA: true}, authorityKey)
	c.Assert(err, IsNil)
	parameters := SigningParameters{SerialNumber: 1, NotBefore: CertificateNotBefore(), NotAfter: CACertificateNotAfter(0)}
	authority, err := SignCertificate(csr, nil, authorityKey, parameters)
	c.Assert(err, IsNil)
	for _, keyType := range []PrivateKeyType{PrivateKeyTypeEcp384, PrivateKeyTypeEcp521, PrivateKeyTypeRsa2048} {
		key, err := GeneratePrivateKey(keyType)
		c.Assert(err, IsNil)
		csr, err := GenerateCSR(pkix.Name{CommonName: keyType.String()}, CSRParameters{KeyUsage: x509.KeyUsageCertSign, IsCA: true}, key)
		c.Assert(err, IsNil)
		parameters.SerialNumber++
		signed, err := SignCertificate(csr, authority, authorityKey, parameters)
		c.Assert(err, IsNil, Commentf("%s", keyType))
		c.Check(signed.CheckSignatureFrom(authority), IsNil, Commentf("%s", keyType))
	}
}
