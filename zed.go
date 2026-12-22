// Package zed reads and writes Prim'X ZED! encrypted archives (.zed).
//
// The format follows Sylvain Beucler's ".zed archive file format" (2017): an
// MS-CFB container whose metadata stream holds an obfuscated access list
// (_ctlfile) and the file list (_catalog), and one AES-CBC encrypted, zlib
// compressed stream per file. Archives can be opened with a password or a
// matching RSA key.
//
// The archive is untrusted input. Iteration counts, entry counts, metadata
// size and decompressed file size are bounded by Limits and refused before the
// work is done.
package zed

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/go-filesystems/cfb"
)

// maxSalt bounds the salts and the wrapped key, whose lengths come from the
// file (the format uses 8 and 16 to 48).
const maxSalt = 256

const (
	metadataStream = "\x05" + "5haaaaqaIekzeecnWj31zxh0Nc"
	trailerText    = "ZoneCentral (R)\x00"
)

var (
	delimiter = []byte{0x07, 0x65, 0x92, 0x1A, 0x2A, 0x07, 0x74, 0x53, 0x47, 0x52, 0x07, 0x33, 0x61, 0x71, 0x93, 0x00}
	staticKey = []byte{0x37, 0xF1, 0x3C, 0xF8, 0x1C, 0x78, 0x0A, 0xF2, 0x6B, 0x6A, 0x52, 0x65, 0x4F, 0x79, 0x4A, 0xEF}
)

// Limits bounds the work an archive can ask for. A zero field takes the value
// of DefaultLimits.
type Limits struct {
	MaxIterations int // PBA/PBE iteration count one user may declare
	// MaxTotalIterations bounds the hash iterations Open may be asked for, all
	// users together: each user's PBA count, plus three times the largest PBE
	// count (the key takes up to two passes, the IV one). Zero means four times
	// MaxIterations, so that one user at MaxIterations always fits.
	MaxTotalIterations int
	MaxUsers           int   // password users examined
	MaxEntries         int   // files and directories in the catalog
	MaxDepth           int   // directory nesting
	MaxPathBytes       int   // length of an entry's slash-separated path
	MaxTotalPathBytes  int   // bytes of all the entries' paths together
	MaxMetadata        int64 // bytes of the metadata stream
	MaxFileSize        int64 // decompressed bytes of one file
}

// DefaultLimits returns the limits Open uses: 10 million iterations for one
// user (ZEDFREE writes 100000 and 200000) and 40 million hash iterations for
// all of them (four times the first: one user at the limit fits), 64 users,
// 100000 entries nested at most 256 deep, paths of at most 4096 bytes and 64
// MiB of paths in all, 64 MiB of metadata and 4 GiB per file.
func DefaultLimits() Limits {
	return Limits{MaxIterations: 10_000_000, MaxTotalIterations: 40_000_000, MaxUsers: 64, MaxEntries: 100_000,
		MaxDepth: 256, MaxPathBytes: 4096, MaxTotalPathBytes: 64 << 20, MaxMetadata: 64 << 20, MaxFileSize: 4 << 30}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxIterations <= 0 {
		l.MaxIterations = d.MaxIterations
	}
	if l.MaxTotalIterations <= 0 { // four times the per-user limit, whatever that is
		l.MaxTotalIterations = 4 * min(l.MaxIterations, math.MaxInt/4) // no overflow on 32 bits
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = d.MaxDepth
	}
	if l.MaxPathBytes <= 0 {
		l.MaxPathBytes = d.MaxPathBytes
	}
	if l.MaxTotalPathBytes <= 0 {
		l.MaxTotalPathBytes = d.MaxTotalPathBytes
	}
	if l.MaxUsers <= 0 {
		l.MaxUsers = d.MaxUsers
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = d.MaxEntries
	}
	if l.MaxMetadata <= 0 {
		l.MaxMetadata = d.MaxMetadata
	}
	if l.MaxFileSize <= 0 {
		l.MaxFileSize = d.MaxFileSize
	}
	return l
}

// Option configures Open.
type Option func(*Limits)

// WithLimits replaces the default limits; zero fields keep their default.
func WithLimits(l Limits) Option { return func(dst *Limits) { *dst = l } }

// Entry is a file or a directory of the archive.
type Entry struct {
	ID       [16]byte
	Name     string // the file name, decrypted
	Path     string // slash-separated, from the top of the archive
	Dir      bool
	Size     int64 // decompressed size
	Created  time.Time
	Modified time.Time
	Accessed time.Time

	parent [16]byte
}

// User describes one entry of the access list.
type User struct {
	Login     string
	Method    string // "password", "rsa", or "zaf"
	Admin     bool
	HashFunc  int            // pkcs12_hashfunc: 21 SHA-1, 22 SHA-256; password users only
	Iter      int            // pba_iter; password users only
	PublicKey *rsa.PublicKey // RSA and ZAF users, when recognized
	KeyFile   string         // ZAF file reference, when present
	Recovery  bool           // ZAF recovery entry marker
}

// Info is what the obfuscated _ctlfile says about the archive. It needs no
// password.
type Info struct {
	Version        string // "0100" (ZED! Free) or "0200"
	PathName       string // archive_pathname
	CreatedWith    string // archive_createdwith, empty when absent
	Created        time.Time
	EncryptionMode int // 103 STREAM, 104 CTS
	KeyBytes       int // encryption_strength
	Users          []User
}

// Archive is an open, unlocked .zed archive.
type Archive struct {
	cf      *cfb.File
	dec     *decryptor
	lim     Limits
	info    Info
	entries []Entry
	byPath  map[string]int
	closer  io.Closer
}

// Info returns the archive properties.
func (a *Archive) Info() Info { return a.info }

// Entries returns the files and directories in catalog order.
func (a *Archive) Entries() []Entry { return append([]Entry(nil), a.entries...) }

// Lookup returns the entry at a slash-separated path, or nil.
func (a *Archive) Lookup(path string) *Entry {
	if i, ok := a.byPath[strings.Trim(path, "/")]; ok {
		return &a.entries[i]
	}
	return nil
}

// Close releases the file opened by OpenFile; it is a no-op after Open.
func (a *Archive) Close() error {
	if a.closer == nil {
		return nil
	}
	return a.closer.Close()
}

// fileSize is replaceable so that tests can make Stat fail.
var fileSize = func(f *os.File) (int64, error) { return f.Seek(0, io.SeekEnd) }

// OpenFile opens the .zed archive at path.
func OpenFile(path, password string, opts ...Option) (*Archive, error) {
	return openFile(path, func(r io.ReaderAt, size int64) (*Archive, error) { return Open(r, size, password, opts...) })
}

func openSource(path string) (*os.File, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	size, err := fileSize(f)
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, size, nil
}

func openFile(path string, open func(io.ReaderAt, int64) (*Archive, error)) (*Archive, error) {
	f, size, err := openSource(path)
	if err != nil {
		return nil, err
	}
	a, err := open(f, size)
	if err != nil {
		f.Close()
		return nil, err
	}
	a.closer = f
	return a, nil
}

// Open unlocks the archive held by r, which is size bytes long.
func Open(r io.ReaderAt, size int64, password string, opts ...Option) (*Archive, error) {
	return openArchive(r, size, archiveLimits(opts), func(g *control, lim Limits, _ metadataBlobs) ([]byte, error) {
		return g.unlock(password, lim)
	})
}

// InspectFile returns access and format metadata without unlocking the archive.
func InspectFile(path string, opts ...Option) (Info, error) {
	f, size, err := openSource(path)
	if err != nil {
		return Info{}, err
	}
	defer f.Close()
	return Inspect(f, size, opts...)
}

// Inspect reads the archive control properties without opening the catalog.
func Inspect(r io.ReaderAt, size int64, opts ...Option) (Info, error) {
	_, g, _, err := readArchiveControl(r, size, archiveLimits(opts), false)
	if err != nil {
		return Info{}, err
	}
	return g.info, nil
}

func archiveLimits(opts []Option) Limits {
	var lim Limits
	for _, o := range opts {
		o(&lim)
	}
	return lim.withDefaults()
}

func readArchiveControl(r io.ReaderAt, size int64, lim Limits, needCatalog bool) (*cfb.File, *control, metadataBlobs, error) {
	cf, err := cfb.Open(r, size)
	if err != nil {
		return nil, nil, metadataBlobs{}, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	e := cf.Lookup(metadataStream)
	if e == nil {
		return nil, nil, metadataBlobs{}, fmt.Errorf("%w: no metadata stream: not a .zed archive", ErrFormat)
	}
	meta, err := cf.ReadAll(e, lim.MaxMetadata)
	if err != nil {
		if errors.Is(err, cfb.ErrLimit) {
			return nil, nil, metadataBlobs{}, fmt.Errorf("%w: %w", ErrLimit, err)
		}
		return nil, nil, metadataBlobs{}, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	blobs, err := readBlobs(meta, needCatalog)
	if err != nil {
		return nil, nil, metadataBlobs{}, err
	}
	g, err := parseControl(blobs.control, lim)
	return cf, g, blobs, err
}

func openArchive(r io.ReaderAt, size int64, lim Limits, unlock func(*control, Limits, metadataBlobs) ([]byte, error)) (*Archive, error) {
	cf, g, blobs, err := readArchiveControl(r, size, lim, true)
	if err != nil {
		return nil, err
	}
	key, err := unlock(g, lim, blobs)
	if err != nil {
		return nil, err
	}
	dec, err := newDecryptor(key, g.iv, uint32(g.info.EncryptionMode))
	clear(key)
	if err != nil {
		return nil, err
	}
	dec.perFile = g.info.Version == "0200"
	entries, err := parseCatalog(blobs.catalog, dec, lim)
	if err != nil {
		return nil, err
	}
	byPath := make(map[string]int, len(entries))
	for i := range entries {
		byPath[entries[i].Path] = i // paths are unique: parseCatalog refused duplicates
	}
	return &Archive{cf: cf, dec: dec, lim: lim, info: g.info, entries: entries, byPath: byPath}, nil
}

// control is the decoded _ctlfile.
type control struct {
	info     Info
	iv       []byte
	users    []user
	rsaUsers []rsaAccess
	sealKey  []byte
}

type user struct {
	files, pbeSalt, pbaSalt, pbaSum []byte
	pbeIter, pbaIter, hash          uint32
	login                           string
}

// parseControl removes the static-key obfuscation of _ctlfile and decodes it.
func parseControl(blob []byte, lim Limits) (*control, error) {
	const head, tail = 16 + 2 + 16, 4 + 16 + 16
	if len(blob) < head+tail ||
		!bytes.Equal(blob[:16], delimiter) ||
		!bytes.Equal(blob[len(blob)-32:len(blob)-16], delimiter) ||
		string(blob[len(blob)-16:]) != trailerText {
		return nil, fmt.Errorf("%w: _ctlfile delimiters", ErrFormat)
	}
	ver := hex.EncodeToString(blob[16:18])
	if ver != "0100" && ver != "0200" {
		return nil, fmt.Errorf("%w: _ctlfile version %s", ErrUnsupported, ver)
	}
	b, _ := aes.NewCipher(staticKey)
	plain := decryptStream(b, blob[18:34], blob[34:len(blob)-36])
	top, err := parseTLV(plain)
	if err != nil {
		return nil, err
	}
	g := &control{info: Info{Version: ver}}
	g.sealKey, _ = top.first(tagSealKey)
	props, ok := top.first(tagFileProps)
	if !ok {
		return nil, fmt.Errorf("%w: _ctlfile has no archive properties", ErrFormat)
	}
	fields, err := parseTLV(props)
	if err != nil {
		return nil, err
	}
	if err := g.globals(fields); err != nil {
		return nil, err
	}
	if extra, ok := top.first(tagExtraProps); ok {
		if err := g.extra(extra); err != nil {
			return nil, err
		}
	}
	if acl, ok := top.first(tagAccessList); ok {
		if err := g.access(acl, lim, false); err != nil {
			return nil, err
		}
	}
	return g, nil
}

func (g *control) globals(t tlvs) error {
	var err error
	if v, ok := t.first(tagArchivePath); ok {
		if g.info.PathName, err = utf16le(v); err != nil {
			return err
		}
	}
	mode, ok, err := t.u32(tagEncMode)
	if err != nil || !ok {
		return fmt.Errorf("%w: encryption_mode missing or invalid", ErrFormat)
	}
	strength, ok, err := t.u32(tagEncStrength)
	if err != nil || !ok {
		return fmt.Errorf("%w: encryption_strength missing or invalid", ErrFormat)
	}
	g.info.EncryptionMode, g.info.KeyBytes = int(mode), int(strength)
	if g.iv, ok = t.first(tagFilesIV); !ok {
		return fmt.Errorf("%w: files_iv missing", ErrFormat)
	}
	return nil
}

func (g *control) extra(b []byte) error {
	t, err := parseTLV(b)
	if err != nil {
		return err
	}
	if v, ok := t.first(tagCreationTime); ok {
		if g.info.Created, err = filetime(v); err != nil {
			return err
		}
	}
	if v, ok := t.first(tagCreatedWith); ok {
		if g.info.CreatedWith, err = utf16le(v); err != nil {
			return err
		}
	}
	return nil
}

func (g *control) access(b []byte, lim Limits, keyFile bool) error {
	t, err := parseTLV(b)
	if err != nil {
		return err
	}
	for _, it := range t {
		if it.tag != tagPasswordUser && it.tag != tagRSAUser && it.tag != tagZAFUser {
			continue
		}
		if len(g.info.Users) >= lim.MaxUsers {
			return fmt.Errorf("%w: more than %d users", ErrLimit, lim.MaxUsers)
		}
		ut, err := parseTLV(it.val)
		if err != nil {
			return err
		}
		u := User{Method: "rsa"}
		switch it.tag {
		case tagPasswordUser:
			u.Method = "password"
		case tagZAFUser:
			u.Method = "zaf"
		}
		var raw user
		if v, ok := ut.first(tagLogin); ok {
			if raw.login, err = utf16le(v); err != nil {
				return err
			}
			u.Login = raw.login
		}
		if it.tag == tagZAFUser {
			if v, ok := ut.first(tagZAFName); ok {
				name, err := utf16le(v)
				if err != nil {
					return err
				}
				u.KeyFile = name
			}
			if flag, ok := ut.first(tagRecovery); ok {
				u.Recovery = len(flag) == 1 && flag[0] == 1
			}
		}
		_, u.Admin = ut.first(0x807e0100)
		raw.files, _ = ut.first(tagFilesKeyCT)
		if it.tag == tagPasswordUser {
			if keyFile {
				mode, present, err := ut.u32(tagWrapMode)
				if err != nil || (present && mode != 102) {
					return fmt.Errorf("%w: invalid ZAF password wrapping mode", ErrFormat)
				}
			}
			var ok1, ok2, ok3 bool
			raw.hash, ok1, err = ut.u32(tagHashFunc)
			if err != nil {
				return err
			}
			raw.pbeIter, ok2, err = ut.u32(tagPBEIter)
			if err != nil {
				return err
			}
			raw.pbaIter, ok3, err = ut.u32(tagPBAIter)
			if err != nil {
				return err
			}
			raw.pbeSalt, _ = ut.first(tagPBESalt)
			raw.pbaSalt, _ = ut.first(tagPBASalt)
			raw.pbaSum, _ = ut.first(tagPBAChecksum)
			if !ok1 || !ok2 || !ok3 || raw.files == nil || raw.pbaSum == nil {
				return fmt.Errorf("%w: password user %q lacks a field", ErrFormat, raw.login)
			}
			u.HashFunc, u.Iter = int(raw.hash), int(raw.pbaIter)
			g.users = append(g.users, raw)
		} else {
			u.PublicKey = accessPublicKey(it.tag, ut)
			if u.PublicKey != nil {
				g.rsaUsers = append(g.rsaUsers, rsaAccess{u.PublicKey, raw.files, ut})
			}
		}
		g.info.Users = append(g.info.Users, u)
	}
	return nil
}

// unlock finds the password user the password opens and returns the file key.
func (g *control) unlock(password string, lim Limits) ([]byte, error) {
	if len(g.users) == 0 {
		return nil, fmt.Errorf("%w: no password user (RSA key users only)", ErrUnsupported)
	}
	if g.info.KeyBytes != 16 && g.info.KeyBytes != 24 && g.info.KeyBytes != 32 {
		return nil, fmt.Errorf("%w: encryption_strength %d", ErrUnsupported, g.info.KeyBytes)
	}
	// Refuse before deriving anything: every length and count that sets the
	// cost of a derivation comes from the file. The budget is in PKCS#12
	// SHA-256 rounds: an iteration of PBKDF2-HMAC-SHA-512 counts as many as it
	// costs, and each scheme is counted as it derives.
	var total, maxPBE uint64
	for _, u := range g.users {
		h, err := hashFor(u.hash)
		if err != nil {
			return nil, err
		}
		if len(u.pbaSum) == 0 || len(u.pbaSum) > h.size || len(u.pbaSalt) > maxSalt || len(u.pbeSalt) > maxSalt || len(u.files) > maxSalt {
			return nil, fmt.Errorf("%w: user %q has a pba_checksum of %d bytes (1 to %d allowed), salts of %d and %d bytes, a key of %d bytes (%d allowed)",
				ErrFormat, u.login, len(u.pbaSum), h.size, len(u.pbaSalt), len(u.pbeSalt), len(u.files), maxSalt)
		}
		if uint64(u.pbaIter)*h.weight() > uint64(lim.MaxIterations) || uint64(u.pbeIter)*h.weight() > uint64(lim.MaxIterations) {
			return nil, fmt.Errorf("%w: user %q declares %d/%d iterations of weight %d, limit %d", ErrLimit, u.login, u.pbaIter, u.pbeIter, h.weight(), lim.MaxIterations)
		}
		if u.pbaIter == 0 || u.pbeIter == 0 {
			return nil, fmt.Errorf("%w: user %q declares zero iterations", ErrFormat, u.login)
		}
		pba, pbe := h.cost(uint64(u.pbaIter), uint64(u.pbeIter), g.info.KeyBytes)
		total += pba // every user's check is tried
		maxPBE = max(maxPBE, pbe)
	}
	// Worst case: every user's check, then the key and the IV of one user.
	if total += maxPBE; total > uint64(lim.MaxTotalIterations) {
		return nil, fmt.Errorf("%w: %d SHA-256 rounds asked for, limit %d", ErrLimit, total, lim.MaxTotalIterations)
	}
	for _, u := range g.users {
		h, _ := hashFor(u.hash)
		sum, err := h.check(password, u.pbaSalt, int(u.pbaIter), len(u.pbaSum))
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnsupported, err)
		}
		match := subtle.ConstantTimeCompare(sum, u.pbaSum) == 1
		clear(sum)
		if !match {
			continue
		}
		kek, iv, err := h.keyIV(password, u.pbeSalt, int(u.pbeIter), g.info.KeyBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnsupported, err)
		}
		key, err := unwrapKey(kek, iv, u.files)
		clear(kek)
		clear(iv)
		return key, err
	}
	return nil, ErrPassword
}

// unwrapKey decrypts files_key_ciphertext: AES-CBC with PKCS#7 padding.
func unwrapKey(kek, iv, ct []byte) ([]byte, error) {
	b, _ := aes.NewCipher(kek) // kek is 16, 24 or 32 bytes: checked by unlock
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("%w: files_key_ciphertext of %d bytes", ErrFormat, len(ct))
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(b, iv).CryptBlocks(pt, ct)
	pad := int(pt[len(pt)-1])
	if pad < 1 || pad > aes.BlockSize || pad > len(pt) {
		clear(pt)
		return nil, fmt.Errorf("%w: files_key_ciphertext padding", ErrFormat)
	}
	for _, c := range pt[len(pt)-pad:] {
		if int(c) != pad {
			clear(pt)
			return nil, fmt.Errorf("%w: files_key_ciphertext padding", ErrFormat)
		}
	}
	return pt[:len(pt)-pad], nil
}

// parseCatalog decodes _catalog and rebuilds the hierarchy.
func parseCatalog(blob []byte, d *decryptor, lim Limits) ([]Entry, error) {
	top, err := parseTLV(blob)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	byID := map[[16]byte]int{}
	for _, it := range top {
		if it.tag != tagFileProps {
			continue
		}
		if len(entries) >= lim.MaxEntries {
			return nil, fmt.Errorf("%w: more than %d catalog entries", ErrLimit, lim.MaxEntries)
		}
		e, err := parseEntry(it.val, d)
		if err != nil {
			return nil, err
		}
		if _, dup := byID[e.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate file_id %x", ErrFormat, e.ID)
		}
		byID[e.ID] = len(entries)
		entries = append(entries, e)
	}
	if err := buildPaths(entries, byID, lim); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(entries))
	for i := range entries {
		if _, dup := seen[entries[i].Path]; dup {
			return nil, fmt.Errorf("%w: two entries at %q", ErrFormat, entries[i].Path)
		}
		seen[entries[i].Path] = struct{}{}
	}
	return entries, nil
}

// buildPaths sets every entry's Path in linear time: each path is its
// parent's plus a name, computed once and parents first. Depth and path length
// are bounded before any string is built, so a hostile chain of parents costs
// a counter, not a quadratic amount of copying.
func buildPaths(entries []Entry, byID map[[16]byte]int, lim Limits) error {
	const (
		unseen = iota
		visiting
		done
	)
	state := make([]uint8, len(entries))
	depth := make([]int, len(entries))
	plen := make([]int, len(entries))
	var zero [16]byte
	var chain []int
	order := make([]int, 0, len(entries)) // parents before children
	var total int64                       // bytes of all the paths together
	for i := range entries {
		// Climb to the first resolved ancestor (or the top), marking the way.
		chain = chain[:0]
		for cur := i; state[cur] != done; {
			if state[cur] == visiting {
				return fmt.Errorf("%w: entry %q is its own ancestor", ErrFormat, entries[cur].Name)
			}
			state[cur] = visiting
			chain = append(chain, cur)
			p := entries[cur].parent
			if p == zero {
				break
			}
			j, ok := byID[p]
			if !ok || !entries[j].Dir {
				return fmt.Errorf("%w: entry %q has a missing or non-directory parent", ErrFormat, entries[cur].Name)
			}
			cur = j
		}
		// Resolve from the top of the chain down.
		for k := len(chain) - 1; k >= 0; k-- {
			e := chain[k]
			d, l := 1, len(entries[e].Name)
			if p := entries[e].parent; p != zero {
				j := byID[p]
				d, l = depth[j]+1, plen[j]+1+l
			}
			if d > lim.MaxDepth || l > lim.MaxPathBytes {
				return fmt.Errorf("%w: entry %q is %d levels deep with a path of %d bytes (limits %d and %d)",
					ErrLimit, entries[e].Name, d, l, lim.MaxDepth, lim.MaxPathBytes)
			}
			if total += int64(l); total > int64(lim.MaxTotalPathBytes) {
				return fmt.Errorf("%w: the paths of the catalog hold more than %d bytes together", ErrLimit, lim.MaxTotalPathBytes)
			}
			depth[e], plen[e], state[e] = d, l, done
			order = append(order, e)
		}
	}
	// The bytes are now bounded: build the strings, parents first.
	for _, e := range order {
		entries[e].Path = entries[e].Name
		if p := entries[e].parent; p != zero {
			entries[e].Path = entries[byID[p]].Path + "/" + entries[e].Name
		}
	}
	return nil
}

func parseEntry(b []byte, d *decryptor) (Entry, error) {
	var e Entry
	t, err := parseTLV(b)
	if err != nil {
		return e, err
	}
	id, ok := t.first(tagFileID)
	if !ok || len(id) != 16 {
		return e, fmt.Errorf("%w: file_id missing or not 16 bytes", ErrFormat)
	}
	copy(e.ID[:], id)
	if p, ok := t.first(tagParentID); ok {
		if len(p) != 16 {
			return e, fmt.Errorf("%w: parent_directory_id of %d bytes", ErrFormat, len(p))
		}
		copy(e.parent[:], p)
	}
	if ct, ok := t.first(tagNameCiphertext); ok {
		fd := d.withFile(e.ID)
		e.Name, err = utf16le(fd.decrypt(fd.iv[:], ct))
	} else if v, ok := t.first(tagHalfAnon); ok {
		e.Name, err = utf16le(v)
	}
	if err != nil {
		return e, err
	}
	if !usableName(e.Name) {
		return e, fmt.Errorf("%w: unusable file name %q", ErrFormat, e.Name)
	}
	if v, ok := t.first(tagFileSize); ok {
		if len(v) != 8 {
			return e, fmt.Errorf("%w: file_size of %d bytes", ErrFormat, len(v))
		}
		n := leUint64(v)
		if n > 1<<62 {
			return e, fmt.Errorf("%w: file_size %d", ErrFormat, n)
		}
		e.Size = int64(n)
	}
	for _, f := range []struct {
		tag uint32
		dst *time.Time
	}{{tagFileCreated, &e.Created}, {tagFileWritten, &e.Modified}, {tagFileAccessed, &e.Accessed}} {
		if v, ok := t.first(f.tag); ok {
			if *f.dst, err = filetime(v); err != nil {
				return e, err
			}
		}
	}
	if v, ok := t.first(tagIsDir); ok {
		n, err := beUint(v)
		if err != nil {
			return e, err
		}
		e.Dir = n == 1
	}
	return e, nil
}

// usableName refuses names that would escape a directory or name a device
// when extracted, on every OS: empty, "." and "..", the separators / and \,
// ':' (drive letters, NTFS streams), NUL, a trailing dot or space (Windows
// drops them, so "a." and "a" would collide), and the Windows reserved device
// names, which are the rules of Go's filepath.IsLocal on Windows (CON, PRN,
// AUX, NUL, COM1-9 and LPT1-9 with the superscript digits too, CONIN$ and
// CONOUT$), alone or followed by an extension.
func usableName(n string) bool {
	if n == "" || n == "." || n == ".." || strings.ContainsAny(n, "/\\:\x00") {
		return false
	}
	if last := n[len(n)-1]; last == '.' || last == ' ' {
		return false
	}
	// A device name may be followed by anything after a dot, and by spaces.
	base, _, _ := strings.Cut(n, ".")
	return !reservedBase(strings.TrimRight(base, " "))
}

// reservedBase reports whether name is a Windows device name, ignoring ASCII
// case (as Go does: only A-Z fold).
func reservedBase(name string) bool {
	up := []byte(name)
	for i, c := range up {
		if c >= 'a' && c <= 'z' {
			up[i] = c - 'a' + 'A'
		}
	}
	switch s := string(up); {
	case s == "CON" || s == "PRN" || s == "AUX" || s == "NUL", s == "CONIN$", s == "CONOUT$":
		return true
	case len(s) == 4 && (s[:3] == "COM" || s[:3] == "LPT"):
		return s[3] >= '1' && s[3] <= '9'
	case len(s) == 5 && (s[:3] == "COM" || s[:3] == "LPT"): // COM¹ COM² COM³: C2 B9, C2 B2, C2 B3
		return s[3] == 0xC2 && (s[4] == 0xB9 || s[4] == 0xB2 || s[4] == 0xB3)
	}
	return false
}

func leUint64(b []byte) uint64 {
	var v uint64
	for i := 7; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v
}

// streamName is the CFB stream holding a file: the bytes of file_id shuffled
// 3 2 1 0 5 4 7 6 8..15 and hex encoded, without the usual trailing NUL byte.
func streamName(id [16]byte) string {
	order := [16]int{3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15}
	var s [16]byte
	for i, j := range order {
		s[i] = id[j]
	}
	n := 16
	if s[15] == 0 {
		n = 15
	}
	return strings.ToUpper(hex.EncodeToString(s[:n]))
}
