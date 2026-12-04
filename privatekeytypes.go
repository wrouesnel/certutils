//go:generate go tool go-enum --lower --names
package certutils

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
)

type ErrPrivateKeyGeneration struct {
	Reason string
}

func (e ErrPrivateKeyGeneration) Error() string {
	return e.Reason
}

type ErrUnknownPrivateKey struct {
}

func (e ErrUnknownPrivateKey) Error() string {
	return "unknown private key type"
}

// PrivateKeyType is the list of allowable private key types.
//
// ecp256 remains available for compatibility, but is not recommended for new keys: see
// DefaultPrivateKeyType.
// ENUM(rsa2048, rsa3076, rsa4096, ecp256, ecp384, ecp521)
type PrivateKeyType string

// PrivateKeyTypeRsa3072 is a 3072-bit RSA key: it is the correctly spelled name for PrivateKeyTypeRsa3076.
//
// The enum value was misspelled "rsa3076" when it was added, though it has always generated 3072-bit
// keys. It is kept, as is the string "rsa3076", which GetPrivateKeyType returns and which existing
// callers and configuration may store, so this alias has the same value. The string "rsa3072" is also
// accepted by ParsePrivateKeyType (and so IsValid) and by GeneratePrivateKey.
const PrivateKeyTypeRsa3072 = PrivateKeyTypeRsa3076

// privateKeyTypeRsa3072Name is the correctly spelled string for PrivateKeyTypeRsa3072.
const privateKeyTypeRsa3072Name = "rsa3072"

func init() {
	// The enum's lookup table is generated, so the alias is added here, where regenerating keeps it.
	_PrivateKeyTypeValue[privateKeyTypeRsa3072Name] = PrivateKeyTypeRsa3072
}

// DefaultPrivateKeyType is the key type GeneratePrivateKey generates when it is given no type.
//
// It is ECDSA P-384, not P-256. In December 2026 the NSA advised an accelerated move to post-quantum
// cryptography, listing elliptic curves other than P-384 and P-521 among the algorithms to find and
// replace, and Chrome announced it will stop trusting P-256 certificate authority keys from
// 15 March 2027, recommending P-384 or RSA of at least 3072 bits instead.
const DefaultPrivateKeyType = PrivateKeyTypeEcp384

// PublicKey detects the type of key and returns its PublicKey.
func PublicKey(priv interface{}) interface{} {
	switch key := priv.(type) {
	case *rsa.PrivateKey:
		return &key.PublicKey
	case *ecdsa.PrivateKey:
		return &key.PublicKey
	case x509.Certificate:
		// For handling CSR requests
		return key.PublicKey
	default:
		return nil
	}
}

// GetPrivateKeyType returns the type of private key according to the known
// types in this package, or an error if it does not match.
func GetPrivateKeyType(priv interface{}) (PrivateKeyType, error) {
	switch key := priv.(type) {
	case *rsa.PrivateKey:
		switch key.N.BitLen() {
		case 2048:
			return PrivateKeyTypeRsa2048, nil
		case 3072:
			return PrivateKeyTypeRsa3076, nil
		case 4096:
			return PrivateKeyTypeRsa4096, nil
		default:
			return "", &ErrUnknownPrivateKey{}
		}
	case *ecdsa.PrivateKey:
		switch key.Curve.Params().Name {
		case elliptic.P256().Params().Name:
			return PrivateKeyTypeEcp256, nil
		case elliptic.P384().Params().Name:
			return PrivateKeyTypeEcp384, nil
		case elliptic.P521().Params().Name:
			return PrivateKeyTypeEcp521, nil
		default:
			return "", &ErrUnknownPrivateKey{}
		}
	default:
		return "", &ErrUnknownPrivateKey{}
	}
}

// GeneratePrivateKey generates a new secure private key based on the type requested.
// An empty keyType generates a key of DefaultPrivateKeyType.
func GeneratePrivateKey(keyType PrivateKeyType) (interface{}, error) {
	switch keyType {
	case "":
		keyType = DefaultPrivateKeyType
	case privateKeyTypeRsa3072Name:
		keyType = PrivateKeyTypeRsa3072
	}
	switch keyType {
	case PrivateKeyTypeRsa2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case PrivateKeyTypeRsa3076:
		return rsa.GenerateKey(rand.Reader, 3072)
	case PrivateKeyTypeRsa4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	// P224 curve is disabled because Red Hat disable it.
	case PrivateKeyTypeEcp256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case PrivateKeyTypeEcp384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case PrivateKeyTypeEcp521:
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	default:
		return nil, &ErrPrivateKeyGeneration{fmt.Sprintf("unknown key type: %s", keyType)}
	}
}
