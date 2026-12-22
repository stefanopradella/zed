package zed

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

const zafTestPassword = "synthetic ZAF password \U0001f510"
const zafRecoveryPassword = "synthetic recovery password"

func rsaFixtureKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func buildTestZAF(t *testing.T, key *rsa.PrivateKey, hash, mode uint32, pkcs8 bool,
	edit func(level string, tag uint32, value []byte) ([]byte, bool)) []byte {
	t.Helper()
	a := defaultArchive()
	a.key = random(32, 808)
	a.edit = edit
	a.extra = map[string][]byte{"user": a.p("user", tagWrapMode, be32(102))}
	der := x509.MarshalPKCS1PrivateKey(key)
	if pkcs8 {
		var err error
		der, err = x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
	}
	block, err := aes.NewCipher(a.key)
	if err != nil {
		t.Fatal(err)
	}
	var wrapped []byte
	switch mode {
	case modeCTS:
		wrapped = encryptCTS(block, a.iv, der)
	case modeStream:
		wrapped = encryptStream(block, a.iv, der)
	default:
		wrapped = pkcs7CBC(block, a.iv, der)
	}
	acl := a.box("top", tagAccessList, "acl",
		a.userTLV(t, tUser{login: "test recovery", password: zafRecoveryPassword, hash: hash, iter: 11}, 0),
		a.userTLV(t, tUser{login: "test recipient", password: zafTestPassword, hash: hash, iter: 11}, 1))
	props := a.box("top", tagFileProps, "glob",
		a.p("glob", tagZAFID, random(16, 621)), a.p("glob", tagArchivePath, u16("Test personal access")),
		a.p("glob", tagZAFPub, x509.MarshalPKCS1PublicKey(&key.PublicKey)),
		a.p("glob", tagEncMode, be32(mode)), a.p("glob", tagEncStrength, be32(uint32(len(a.key)))),
		a.p("glob", tagFilesIV, a.iv), a.p("glob", tagZAFPrivate, wrapped))
	plain := cat(a.p("top", 0x80100200, be32(1)), props, acl, a.p("top", tagZAFCreated, ftBytes(a.created)))
	outerIV := random(aesBlock, 80)
	obfuscation, err := aes.NewCipher(staticKey)
	if err != nil {
		t.Fatal(err)
	}
	return cat(make([]byte, 256), []byte(zafDelimiter), []byte{1, 0}, outerIV, encryptStream(obfuscation, outerIV, plain))
}

func addRSATestAccess(t *testing.T, a *tArchive, key *rsa.PrivateKey, cert bool) {
	t.Helper()
	wrapped, err := rsa.EncryptPKCS1v15(rand.Reader, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	slot, public := uint32(tagZAFUser), put(tagRSAPublicKey, x509.MarshalPKCS1PublicKey(&key.PublicKey))
	if cert {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic recipient"}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		slot, public = tagRSAUser, put(tagCertificate, der)
	}
	if a.extra == nil {
		a.extra = map[string][]byte{}
	}
	a.extra["acl"] = cat(a.extra["acl"], put(slot, put(tagLogin, u16("Test RSA recipient")),
		put(tagFilesKeyCT, wrapped), put(tagWrapMode, be32(1)), public,
		put(tagZAFName, u16("test.zaf")), put(tagRecovery, []byte{1})))
}

func sealTestArchive(t *testing.T, a *tArchive, invalid bool) {
	t.Helper()
	key := random(32, 73)
	iv := random(aesBlock, 48)
	block, err := aes.NewCipher(a.key)
	if err != nil {
		t.Fatal(err)
	}
	a.extra["top"] = put(tagSealKey, put(0x00e00500, pkcs7CBC(block, iv, key)), put(0x00e20500, iv))
	a.opts.seals = func(ctl, catalog []byte) []byte {
		controlDigest, catalogDigest := sha256.Sum256(ctl), sha256.Sum256(catalog)
		if invalid {
			catalogDigest[0] ^= 1
		}
		return cat(put(0x80130500, refHMAC(key, controlDigest[:])), put(0x80150500, refHMAC(key, catalogDigest[:])))
	}
}

func TestZAFArchiveRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		bits        int
		hash, mode  uint32
		cert, pkcs8 bool
	}{
		{2048, hashSHA1, 102, true, false},
		{3072, hashSHA256, 102, false, true},
		{2048, hashPBKDF2SHA512, modeStream, false, false},
		{2048, hashSHA256, modeCTS, false, false},
	} {
		t.Run(fmt.Sprintf("%d/%d/%d", tc.bits, tc.hash, tc.mode), func(t *testing.T) {
			key := rsaFixtureKey(t, tc.bits)
			data := buildTestZAF(t, key, tc.hash, tc.mode, tc.pkcs8, nil)
			zaf, err := ReadZAF(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			info := zaf.Info()
			if info.Name != "Test personal access" || len(info.Users) != 2 || !info.PublicKey.Equal(&key.PublicKey) || info.Created.IsZero() {
				t.Fatal("incorrect ZAF metadata")
			}
			for _, password := range []string{zafTestPassword, zafRecoveryPassword} {
				private, err := zaf.Unlock(password)
				if err != nil || !private.Equal(key) {
					t.Fatalf("ZAF unlock failed: %v", err)
				}
			}
			if _, err := zaf.Unlock("wrong fixture password"); !errors.Is(err, ErrPassword) {
				t.Fatalf("wrong ZAF password: %v", err)
			}
			archive := defaultArchive()
			archive.root = []*tNode{{name: "file.txt", data: []byte("RSA and password access open the same file.")}}
			addRSATestAccess(t, &archive, key, tc.cert)
			sealTestArchive(t, &archive, false)
			path := filepath.Join(t.TempDir(), "fixture.zed")
			if err := os.WriteFile(path, archive.bytes(t), 0600); err != nil {
				t.Fatal(err)
			}
			archiveInfo, err := InspectFile(path)
			if err != nil || len(archiveInfo.Users) != 2 || !key.PublicKey.Equal(archiveInfo.Users[1].PublicKey) {
				t.Fatalf("RSA recipient not found: %v", err)
			}
			if !tc.cert && (!archiveInfo.Users[1].Recovery || archiveInfo.Users[1].KeyFile != "test.zaf") {
				t.Fatal("ZAF recipient flags were not reported")
			}
			private, err := zaf.Unlock(zafTestPassword)
			if err != nil {
				t.Fatal(err)
			}
			result, err := OpenFileWithKey(path, private)
			if err != nil {
				t.Fatal(err)
			}
			defer result.Close()
			checkFiles(t, result, archive.root, "")
			result, err = OpenFile(path, "s3cret")
			if err != nil {
				t.Fatal(err)
			}
			defer result.Close()
			checkFiles(t, result, archive.root, "")
		})
	}
}

func TestZAFRejectsInvalidInput(t *testing.T) {
	key := rsaFixtureKey(t, 2048)
	valid := buildTestZAF(t, key, hashSHA256, 102, false, nil)
	badVersion := bytes.Clone(valid)
	badVersion[272] = 2
	if _, err := ReadZAF(iotest.ErrReader(os.ErrPermission)); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("ZAF read failure: %v", err)
	}
	for _, tc := range []struct {
		name string
		data []byte
		err  error
	}{
		{"truncated", valid[:280], ErrFormat},
		{"partial TLV", valid[:len(valid)-1], ErrFormat},
		{"oversized", make([]byte, maxZAFBytes+1), ErrLimit},
		{"wrapper version", badVersion, ErrUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ReadZAF(bytes.NewReader(tc.data)); !errors.Is(err, tc.err) {
				t.Fatalf("read: %v", err)
			}
		})
	}
	for _, tc := range []struct {
		tag                    uint32
		value                  []byte
		readError, unlockError error
	}{
		{tagZAFID, []byte{1}, ErrFormat, nil},
		{0x80100200, be32(2), ErrUnsupported, nil},
		{tagFileProps, []byte{1}, ErrFormat, nil},
		{tagZAFPub, []byte{1}, ErrFormat, nil},
		{tagFilesIV, []byte{1}, ErrFormat, nil},
		{tagEncMode, nil, ErrFormat, nil},
		{tagEncMode, be32(999), ErrUnsupported, nil},
		{tagZAFPrivate, []byte{1}, ErrFormat, nil},
		{tagZAFCreated, []byte{1}, ErrFormat, nil},
		{tagWrapMode, be32(999), ErrFormat, nil},
		{tagPBAIter, be32(10_000_001), nil, ErrLimit},
		{tagZAFPrivate, bytes.Repeat([]byte{1}, aesBlock), nil, ErrFormat},
	} {
		data := buildTestZAF(t, key, hashSHA256, 102, false, func(_ string, tag uint32, value []byte) ([]byte, bool) {
			if tag == tc.tag {
				return tc.value, true
			}
			return value, true
		})
		zaf, err := ReadZAF(bytes.NewReader(data))
		if !errors.Is(err, tc.readError) {
			t.Fatalf("read with altered tag %x: %v", tc.tag, err)
		}
		if err == nil {
			if _, err := zaf.Unlock(zafTestPassword); !errors.Is(err, tc.unlockError) {
				t.Fatalf("unlock with altered tag %x: %v", tc.tag, err)
			}
		}
	}
}

func TestZAFPrivateKeyValidation(t *testing.T) {
	key := rsaFixtureKey(t, 2048)
	valid := buildTestZAF(t, key, hashSHA256, 102, false, nil)
	for _, tc := range []string{"wrong encoding", "wrong public key", "wrong symmetric key size"} {
		t.Run(tc, func(t *testing.T) {
			zaf, err := ReadZAF(bytes.NewReader(valid))
			if err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "wrong encoding":
				block, _ := aes.NewCipher(random(32, 808))
				zaf.privateKey = pkcs7CBC(block, zaf.control.iv, []byte("invalid DER"))
			case "wrong public key":
				zaf.info.PublicKey = &rsa.PublicKey{N: key.N, E: 3}
			case "wrong symmetric key size":
				zaf.control.info.KeyBytes = 16
				slot := &zaf.control.users[1]
				hash, _ := hashFor(slot.hash)
				wrapKey, wrapIV, err := hash.keyIV(zafTestPassword, slot.pbeSalt, int(slot.pbeIter), 16)
				if err != nil {
					t.Fatal(err)
				}
				block, _ := aes.NewCipher(wrapKey)
				slot.files = pkcs7CBC(block, wrapIV, random(32, 808))
			}
			if _, err := zaf.Unlock(zafTestPassword); !errors.Is(err, ErrFormat) {
				t.Fatalf("invalid ZAF private key accepted: %v", err)
			}
		})
	}
}

func TestRSAArchiveRejectsInvalidAccess(t *testing.T) {
	key, other := rsaFixtureKey(t, 2048), rsaFixtureKey(t, 2048)
	a := defaultArchive()
	addRSATestAccess(t, &a, key, false)
	data := a.bytes(t)
	for _, candidate := range []*rsa.PrivateKey{nil, {}, other} {
		if _, err := OpenWithKey(bytes.NewReader(data), int64(len(data)), candidate); !errors.Is(err, ErrNoAccess) {
			t.Fatalf("unmatched key: %v", err)
		}
	}
	if _, err := OpenWithKey(bytes.NewReader(data), int64(len(data)), key); err != nil {
		t.Fatalf("unsealed archive: %v", err)
	}
	if _, err := InspectFile(filepath.Join(t.TempDir(), "missing.zed")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing archive inspection: %v", err)
	}
	if _, err := Inspect(bytes.NewReader(nil), 0); !errors.Is(err, ErrFormat) {
		t.Fatalf("invalid archive inspection: %v", err)
	}
	sealTestArchive(t, &a, true)
	data = a.bytes(t)
	if _, err := OpenWithKey(bytes.NewReader(data), int64(len(data)), key); !errors.Is(err, ErrFormat) {
		t.Fatalf("bad catalog seal: %v", err)
	}
	sealTestArchive(t, &a, false)
	a.rawCatalog = []byte{1}
	data = a.bytes(t)
	if _, err := Inspect(bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatalf("inspect attempted to decode the catalog: %v", err)
	}
	if _, err := OpenWithKey(bytes.NewReader(data), int64(len(data)), key); err == nil || !strings.Contains(err.Error(), "TLV") {
		t.Fatalf("malformed catalog: %v", err)
	}
}

func TestRSAArchiveInvalidWrappingAndSeals(t *testing.T) {
	key := rsaFixtureKey(t, 2048)
	a := defaultArchive()
	addRSATestAccess(t, &a, key, false)
	ctl, err := parseControl(a.control(t), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*control, *rsaAccess)
		want   error
	}{
		{"key size", func(c *control, _ *rsaAccess) { c.info.KeyBytes = 1 }, ErrUnsupported},
		{"malformed wrap mode", func(_ *control, a *rsaAccess) { a.fields = tlvs{{tagWrapMode, nil}} }, ErrFormat},
		{"unknown wrap mode", func(_ *control, a *rsaAccess) { a.fields = tlvs{{tagWrapMode, be32(2)}} }, ErrUnsupported},
		{"wrong ciphertext size", func(_ *control, a *rsaAccess) { a.wrapped = nil }, ErrFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy, slot := *ctl, ctl.rsaUsers[0]
			tc.change(&copy, &slot)
			if _, err := copy.unlockRSA(key, slot, metadataBlobs{}); !errors.Is(err, tc.want) {
				t.Fatalf("invalid wrapping accepted: %v", err)
			}
		})
	}
	block, _ := aes.NewCipher(a.key)
	keyBlock := func(ct []byte) []byte { return cat(put(0x00e00500, ct), put(0x00e20500, a.iv)) }
	for _, block := range [][]byte{
		{1}, nil, keyBlock([]byte{1}), keyBlock(pkcs7CBC(block, a.iv, []byte{1})),
		keyBlock(pkcs7CBC(block, a.iv, random(32, 15))),
	} {
		ctl.sealKey = block
		if ctl.validMetadataSeal(a.key, metadataBlobs{seals: []byte{1}}) {
			t.Fatal("malformed metadata seal passed validation")
		}
	}
}
