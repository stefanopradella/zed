package zed

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"io"
)

type rsaAccess struct {
	publicKey *rsa.PublicKey
	wrapped   []byte
	fields    tlvs
}

func validRSAKey(key *rsa.PublicKey) bool {
	return key != nil && key.N != nil && key.N.Sign() > 0 && key.N.BitLen() >= 2048 &&
		key.N.BitLen() <= 8192 && key.E >= 3 && key.E <= 1<<31-1 && key.E%2 == 1
}

func accessPublicKey(tag uint32, fields tlvs) *rsa.PublicKey {
	var key *rsa.PublicKey
	if tag == tagZAFUser {
		if der, ok := fields.first(tagRSAPublicKey); ok {
			key, _ = x509.ParsePKCS1PublicKey(der)
		}
	} else if der, ok := fields.first(tagCertificate); ok {
		if cert, err := x509.ParseCertificate(der); err == nil {
			key, _ = cert.PublicKey.(*rsa.PublicKey)
		}
	}
	if !validRSAKey(key) {
		return nil
	}
	return key
}

// OpenFileWithKey opens a .zed archive using a matching RSA recipient key.
func OpenFileWithKey(path string, key crypto.Decrypter, opts ...Option) (*Archive, error) {
	return openFile(path, func(r io.ReaderAt, size int64) (*Archive, error) { return OpenWithKey(r, size, key, opts...) })
}

// OpenWithKey unlocks a .zed archive using its RSAES-PKCS1-v1_5 key wrapping.
func OpenWithKey(r io.ReaderAt, size int64, key crypto.Decrypter, opts ...Option) (*Archive, error) {
	if privateKey, ok := key.(*rsa.PrivateKey); key == nil || (ok && privateKey == nil) {
		return nil, ErrNoAccess
	}
	public, _ := key.Public().(*rsa.PublicKey)
	if !validRSAKey(public) {
		return nil, ErrNoAccess
	}
	return openArchive(r, size, archiveLimits(opts), func(g *control, _ Limits, metadata metadataBlobs) ([]byte, error) {
		for _, slot := range g.rsaUsers {
			if public.Equal(slot.publicKey) {
				return g.unlockRSA(key, slot, metadata)
			}
		}
		return nil, ErrNoAccess
	})
}

func (g *control) unlockRSA(key crypto.Decrypter, slot rsaAccess, metadata metadataBlobs) ([]byte, error) {
	keyBytes := g.info.KeyBytes
	if keyBytes != 16 && keyBytes != 24 && keyBytes != 32 {
		return nil, fmt.Errorf("%w: encryption_strength %d", ErrUnsupported, keyBytes)
	}
	mode, present, err := slot.fields.u32(tagWrapMode)
	if err != nil {
		return nil, err
	}
	if present && mode != 1 {
		return nil, fmt.Errorf("%w: RSA wrapping mode %d", ErrUnsupported, mode)
	}
	if len(slot.wrapped) != slot.publicKey.Size() {
		return nil, fmt.Errorf("%w: invalid wrapped archive key", ErrFormat)
	}
	options := &rsa.PKCS1v15DecryptOptions{}
	if metadata.seals != nil {
		// When a seal authenticates the result, use the standard library's
		// fixed-length session-key mode and report a single validation error.
		options.SessionKeyLen = keyBytes
	}
	fileKey, err := key.Decrypt(rand.Reader, slot.wrapped, options)
	if err != nil || len(fileKey) != keyBytes || !g.validMetadataSeal(fileKey, metadata) {
		clear(fileKey)
		return nil, fmt.Errorf("%w: could not validate the RSA-wrapped archive key", ErrFormat)
	}
	return fileKey, nil
}

func (g *control) validMetadataSeal(fileKey []byte, metadata metadataBlobs) bool {
	if metadata.seals == nil {
		return true
	}
	fields, err := parseTLV(g.sealKey)
	if err != nil {
		return false
	}
	ct, _ := fields.first(0x00e00500)
	iv, _ := fields.first(0x00e20500)
	if len(iv) != aesBlock || len(ct) > 3*aesBlock {
		return false
	}
	sealKey, err := unwrapKey(fileKey, iv, ct)
	if err != nil {
		return false
	}
	defer clear(sealKey)
	if len(sealKey) != 16 && len(sealKey) != 32 {
		return false
	}
	seals, err := parseTLV(metadata.seals)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, sealKey)
	for _, field := range []struct {
		tag  uint32
		blob []byte
	}{{0x80130500, metadata.control}, {0x80150500, metadata.catalog}} {
		digest := sha256.Sum256(field.blob)
		mac.Write(digest[:])
		want, _ := seals.first(field.tag)
		if !hmac.Equal(mac.Sum(nil), want) {
			return false
		}
		mac.Reset()
	}
	return true
}
