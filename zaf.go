package zed

import (
	"bytes"
	"crypto/aes"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"io"
	"time"
)

const (
	maxZAFBytes   = 1 << 20
	zafDelimiter  = "\x07\x33\x61\x71\x93\x07\x65\x92\x1a\x2a\x07\x74\x53\x47\x52\x00"
	tagZAFID      = 0x80250300
	tagZAFPub     = 0x002e0500
	tagZAFPrivate = 0x802f0500
	tagZAFCreated = 0x00160500
)

// ZAFInfo is the public metadata of a personal access file.
type ZAFInfo struct {
	ID        [16]byte
	Name      string
	PublicKey *rsa.PublicKey
	Created   time.Time
	Users     []User
}

// ZAF is a parsed personal access file whose private key is still encrypted.
type ZAF struct {
	info       ZAFInfo
	control    control
	lim        Limits
	privateKey []byte
}

// Info returns the personal access-file metadata.
func (z *ZAF) Info() ZAFInfo { return z.info }

// ReadZAF reads the bounded, obfuscated envelope of a version 0100 ZAF file.
func ReadZAF(r io.Reader, opts ...Option) (*ZAF, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxZAFBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxZAFBytes {
		return nil, ErrLimit
	}
	const banner = 256
	const ivOffset = banner + len(zafDelimiter) + 2
	const payloadOffset = ivOffset + aesBlock
	if len(data) < payloadOffset+8 || !bytes.Equal(data[banner:ivOffset-2], []byte(zafDelimiter)) {
		return nil, fmt.Errorf("%w: invalid ZAF envelope", ErrFormat)
	}
	if data[ivOffset-2] != 1 || data[ivOffset-1] != 0 {
		return nil, fmt.Errorf("%w: ZAF envelope version", ErrUnsupported)
	}
	block, _ := aes.NewCipher(staticKey)
	top, err := parseTLV(decryptStream(block, data[ivOffset:payloadOffset], data[payloadOffset:]))
	if err != nil {
		return nil, err
	}
	version, ok, err := top.u32(0x80100200)
	if err != nil || !ok || version != 1 {
		return nil, fmt.Errorf("%w: ZAF structure version", ErrUnsupported)
	}
	props, _ := top.first(tagFileProps)
	fields, err := parseTLV(props)
	if err != nil {
		return nil, err
	}
	z := &ZAF{lim: archiveLimits(opts)}
	if err := z.control.globals(fields); err != nil {
		return nil, err
	}
	id, _ := fields.first(tagZAFID)
	der, _ := fields.first(tagZAFPub)
	public, err := x509.ParsePKCS1PublicKey(der)
	z.privateKey, _ = fields.first(tagZAFPrivate)
	if err != nil || !validRSAKey(public) || len(id) != len(z.info.ID) ||
		len(z.control.iv) != aesBlock || len(z.privateKey) == 0 {
		return nil, fmt.Errorf("%w: missing or invalid ZAF key properties", ErrFormat)
	}
	mode, keySize := z.control.info.EncryptionMode, z.control.info.KeyBytes
	if (mode != 102 && mode != modeStream && mode != modeCTS) || (keySize != 16 && keySize != 24 && keySize != 32) {
		return nil, fmt.Errorf("%w: ZAF private-key cipher", ErrUnsupported)
	}
	if mode == 102 && len(z.privateKey)%aesBlock != 0 {
		return nil, fmt.Errorf("%w: invalid ZAF private-key length", ErrFormat)
	}
	copy(z.info.ID[:], id)
	z.info.Name, z.info.PublicKey = z.control.info.PathName, public
	if date, ok := top.first(tagZAFCreated); ok {
		if z.info.Created, err = filetime(date); err != nil {
			return nil, err
		}
	}
	acl, _ := top.first(tagAccessList)
	if err := z.control.access(acl, z.lim, true); err != nil {
		return nil, err
	}
	z.info.Users = z.control.info.Users
	return z, nil
}

// Unlock obtains and validates the RSA private key using an authorized ZAF
// password entry. The caller owns the returned private key.
func (z *ZAF) Unlock(password string) (*rsa.PrivateKey, error) {
	key, err := z.control.unlock(password, z.lim)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	if len(key) != z.control.info.KeyBytes {
		return nil, fmt.Errorf("%w: wrong ZAF symmetric key length", ErrFormat)
	}
	var der []byte
	mode := z.control.info.EncryptionMode
	if mode == 102 {
		der, err = unwrapKey(key, z.control.iv, z.privateKey)
		if err != nil {
			return nil, err
		}
	} else {
		block, _ := aes.NewCipher(key)
		if mode == modeCTS {
			der = decryptCTS(block, z.control.iv, z.privateKey)
		} else {
			der = decryptStream(block, z.control.iv, z.privateKey)
		}
	}
	defer clear(der)
	private, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		parsed, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid ZAF private-key encoding", ErrFormat)
		}
		private, _ = parsed.(*rsa.PrivateKey)
	}
	if private == nil || !z.info.PublicKey.Equal(&private.PublicKey) {
		return nil, fmt.Errorf("%w: ZAF key pair mismatch", ErrFormat)
	}
	// crypto/x509 validates parsed RSA keys before returning them.
	return private, nil
}
