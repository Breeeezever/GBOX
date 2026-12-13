// Package store provides durable atomic writes and recoverable file transactions.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func Atomic(path string, data []byte, mode fs.FileMode) error {
	return atomicWrite(path, mode, func(out *os.File) error { _, err := out.Write(data); return err })
}

// AtomicCopy copies only a bounded regular file. The existing destination is
// retained on a read, write, sync or size check failure.
func AtomicCopy(path, source string, mode fs.FileMode, limit int64) error {
	return atomicWrite(path, mode, func(out *os.File) error { return copyBounded(out, source, limit) })
}

func copyBounded(out io.Writer, source string, limit int64) error {
	if limit < 0 || limit > 256<<20 {
		return errors.New("invalid managed file limit")
	}
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return fmt.Errorf("invalid managed file type or size: %s", source)
	}
	f, err := os.Open(source)
	if err != nil {
		return err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, actual) || !actual.Mode().IsRegular() || actual.Size() != info.Size() {
		return fmt.Errorf("source changed before copy: %s", source)
	}
	n, err := io.Copy(out, io.LimitReader(f, limit+1))
	if err != nil {
		return err
	}
	if n > limit || n != info.Size() {
		return fmt.Errorf("source size changed during copy: %s", source)
	}
	return nil
}

func atomicWrite(path string, mode fs.FileMode, write func(*os.File) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".vpskit-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(mode); err == nil {
		err = write(f)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}
func syncDir(path string) {
	if f, e := os.Open(path); e == nil {
		_ = f.Sync()
		_ = f.Close()
	}
}

type Entry struct {
	Path   string `json:"path"`
	Blob   string `json:"blob"`
	Mode   uint32 `json:"mode"`
	SHA256 string `json:"sha256,omitempty"` // absent only in legacy journals
}

// Empty phase identifies a legacy journal. Such a recovery must assume that
// services have already been stopped, even if Activating is false.
type Phase string

const (
	Prepared       Phase = "prepared"
	Metadata       Phase = "metadata"
	Switching      Phase = "switching"
	Verifying      Phase = "verifying"
	RollingBack    Phase = "rolling-back"
	RecoveryFailed Phase = "recovery-failed"
)

type Journal struct {
	Phase      Phase           `json:"phase,omitempty"`
	OwnerPID   int             `json:"owner_pid,omitempty"`
	Activating bool            `json:"activating,omitempty"`
	Version    int             `json:"version"`
	Roots      []string        `json:"roots"`
	Entries    []Entry         `json:"entries"`
	Active     map[string]bool `json:"active"`
	Enabled    map[string]bool `json:"enabled"`
	Committed  bool            `json:"committed"`
}
type Transaction struct {
	Dir     string
	Journal Journal
}

const maxJournalBytes = 4 << 20

func validRoot(path string) bool {
	a, e := filepath.Abs(path)
	return e == nil && filepath.Dir(a) != a && len(a) > 3
}

// Compute the snapshot digest while streaming the original into staging.
func snapshotFile(source, dest string) (string, error) {
	h := sha256.New()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	if err = copyBounded(io.MultiWriter(out, h), source, 256<<20); err == nil {
		err = out.Sync()
	}
	if err = errors.Join(err, out.Close()); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func collect(roots []string) (map[string]fs.FileInfo, error) {
	files := map[string]fs.FileInfo{}
	for _, root := range roots {
		if !validRoot(root) {
			return nil, fmt.Errorf("unsafe transaction root %q", root)
		}
		e := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("managed path cannot be symlink: %s", path)
			}
			if d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("non-regular managed file: %s", path)
			}
			if info.Size() > 256<<20 {
				return fmt.Errorf("managed file too large: %s", path)
			}
			files[path] = info
			return nil
		})
		if e != nil {
			return nil, e
		}
	}
	return files, nil
}
func Begin(dir string, roots []string, active, enabled map[string]bool) (*Transaction, error) {
	return BeginWithOverrides(dir, roots, active, enabled, nil)
}

type SavedFile struct {
	Data []byte
	Mode fs.FileMode
}

// BeginWithOverrides publishes the recovery journal only after the independent
// applied-state baseline has replaced editable input in the snapshot.
func BeginWithOverrides(dir string, roots []string, active, enabled map[string]bool, overrides map[string]SavedFile) (*Transaction, error) {
	if _, e := os.Stat(dir); e == nil {
		return nil, fmt.Errorf("unfinished transaction exists; run recover")
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	roots = append([]string(nil), roots...)
	for i := range roots {
		a, e := filepath.Abs(roots[i])
		if e != nil {
			return nil, e
		}
		roots[i] = a
	}
	files, e := collect(roots)
	if e != nil {
		return nil, e
	}
	if e = os.MkdirAll(filepath.Dir(dir), 0700); e != nil {
		return nil, e
	}
	stage, e := os.MkdirTemp(filepath.Dir(dir), ".transaction-preparing-")
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(stage)
		}
	}()
	t := &Transaction{Dir: stage, Journal: Journal{Version: 1, Phase: Prepared, Roots: roots, Active: active, Enabled: enabled}}
	var total int64
	for _, info := range files {
		total += info.Size()
		if total > 512<<20 {
			return nil, fmt.Errorf("transaction snapshot exceeds 512 MiB")
		}
	}
	if e = checkSpace(stage, total); e != nil {
		return nil, e
	}
	for path, info := range files {
		blob := strconv.Itoa(len(t.Journal.Entries)) + ".bin"
		digest, e := snapshotFile(path, filepath.Join(stage, blob))
		if e != nil {
			return nil, e
		}
		t.Journal.Entries = append(t.Journal.Entries, Entry{Path: path, Blob: blob, Mode: uint32(info.Mode().Perm()), SHA256: digest})
	}
	for path, saved := range overrides {
		if e = t.Override(path, saved.Data, saved.Mode); e != nil {
			return nil, e
		}
	}
	if e = t.save(); e != nil {
		return nil, e
	}
	if e = os.Rename(stage, dir); e != nil {
		return nil, e
	}
	t.Dir = dir
	syncDir(filepath.Dir(dir))
	ok = true
	return t, nil
}
func (t *Transaction) save() error {
	b, e := json.MarshalIndent(t.Journal, "", "  ")
	if e != nil {
		return e
	}
	// Never publish a journal that Open cannot read after an interrupted apply.
	// Many tiny site assets can exceed this before the snapshot byte limit.
	if len(b) > maxJournalBytes {
		return fmt.Errorf("transaction metadata exceeds 4 MiB; reduce managed file count or path lengths")
	}
	return Atomic(filepath.Join(t.Dir, "journal.json"), b, 0600)
}
func Open(dir string, allowed []string) (*Transaction, error) {
	f, e := os.Open(filepath.Join(dir, "journal.json"))
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, maxJournalBytes+1))
	if e != nil {
		return nil, e
	}
	if len(b) > maxJournalBytes {
		return nil, fmt.Errorf("transaction metadata too large")
	}
	t := &Transaction{Dir: dir}
	if e = json.Unmarshal(b, &t.Journal); e != nil {
		return nil, e
	}
	if t.Journal.Version != 1 {
		return nil, fmt.Errorf("unknown transaction version")
	}
	switch t.Journal.Phase {
	case "", Prepared, Switching, Verifying, RollingBack, RecoveryFailed:
	case Metadata:
		if t.Journal.Activating || t.Journal.OwnerPID != 0 {
			return nil, errors.New("metadata transaction cannot activate services")
		}
	default:
		return nil, errors.New("unknown transaction phase")
	}
	expected := map[string]bool{}
	for _, p := range allowed {
		a, e := filepath.Abs(p)
		if e != nil {
			return nil, e
		}
		expected[a] = true
	}
	for _, p := range t.Journal.Roots {
		if !expected[p] {
			return nil, fmt.Errorf("unexpected recovery root %q", p)
		}
	}
	seenPaths, seenBlobs := map[string]bool{}, map[string]bool{}
	for _, entry := range t.Journal.Entries {
		valid := false
		for _, root := range t.Journal.Roots {
			rel, e := filepath.Rel(root, entry.Path)
			if e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				valid = true
				break
			}
		}
		if !valid || filepath.Clean(entry.Path) != entry.Path || filepath.Base(entry.Blob) != entry.Blob || entry.Blob == "." || entry.Blob == ".." || entry.Blob == "" || entry.Mode & ^uint32(0777) != 0 || seenPaths[entry.Path] || seenBlobs[entry.Blob] {
			return nil, fmt.Errorf("unsafe transaction entry")
		}
		seenPaths[entry.Path], seenBlobs[entry.Blob] = true, true
	}
	return t, nil
}

// Override replaces the saved version of a file, e.g. editable state with the
// independent last-successful state. It never changes live files.
func (t *Transaction) Override(path string, data []byte, mode fs.FileMode) error {
	a, e := filepath.Abs(path)
	if e != nil {
		return e
	}
	within := false
	for _, root := range t.Journal.Roots {
		rel, er := filepath.Rel(root, a)
		if er == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			within = true
			break
		}
	}
	if !within {
		return fmt.Errorf("snapshot override outside managed roots")
	}
	if len(data) > 256<<20 {
		return fmt.Errorf("snapshot override exceeds limit")
	}
	for i, entry := range t.Journal.Entries {
		if entry.Path == a {
			if e = Atomic(filepath.Join(t.Dir, entry.Blob), data, 0600); e != nil {
				return e
			}
			t.Journal.Entries[i].Mode = uint32(mode.Perm())
			digest := sha256.Sum256(data)
			t.Journal.Entries[i].SHA256 = hex.EncodeToString(digest[:])
			return t.save()
		}
	}
	blob := strconv.Itoa(len(t.Journal.Entries)) + ".bin"
	if e = Atomic(filepath.Join(t.Dir, blob), data, 0600); e != nil {
		return e
	}
	digest := sha256.Sum256(data)
	t.Journal.Entries = append(t.Journal.Entries, Entry{Path: a, Blob: blob, Mode: uint32(mode.Perm()), SHA256: hex.EncodeToString(digest[:])})
	return t.save()
}

func snapshotDigest(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > 256<<20 {
		return "", fmt.Errorf("invalid snapshot file: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, (256<<20)+1))
	if err != nil {
		return "", err
	}
	if n > 256<<20 {
		return "", fmt.Errorf("snapshot exceeds size limit")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ValidateSnapshot checks every recovery source before services are stopped or
// live files are removed. Legacy journals remain readable without a checksum.
func (t *Transaction) ValidateSnapshot() error {
	for _, entry := range t.Journal.Entries {
		digest, err := snapshotDigest(filepath.Join(t.Dir, entry.Blob))
		if err != nil {
			return fmt.Errorf("recovery snapshot unavailable: %w", err)
		}
		if entry.SHA256 != "" && entry.SHA256 != digest {
			return fmt.Errorf("recovery snapshot checksum mismatch for %s", entry.Path)
		}
	}
	return nil
}
func (t *Transaction) Restore() error {
	if e := t.ValidateSnapshot(); e != nil {
		return e
	}
	now, e := collect(t.Journal.Roots)
	if e != nil {
		return e
	}
	before := map[string]Entry{}
	for _, entry := range t.Journal.Entries {
		before[entry.Path] = entry
	}
	for path := range now {
		if _, ok := before[path]; !ok {
			if e = os.Remove(path); e != nil {
				return e
			}
		}
	}
	for path, entry := range before {
		mode := fs.FileMode(entry.Mode)
		if info, ok := now[path]; ok && info.Mode() == mode && entry.SHA256 != "" {
			if sum, err := snapshotDigest(path); err == nil && sum == entry.SHA256 {
				continue
			}
		}
		if e = atomicWrite(path, mode, func(out *os.File) error {
			h := sha256.New()
			if err := copyBounded(io.MultiWriter(out, h), filepath.Join(t.Dir, entry.Blob), 256<<20); err != nil {
				return err
			}
			if entry.SHA256 != "" && hex.EncodeToString(h.Sum(nil)) != entry.SHA256 {
				return fmt.Errorf("recovery snapshot changed: %s", path)
			}
			return nil
		}); e != nil {
			return e
		}
	}
	return nil
}
func (t *Transaction) Finish() error {
	t.Journal.Committed = true
	if e := t.save(); e != nil {
		t.Journal.Committed = false
		return e
	}
	return t.Clean()
}

// SetPhase is persisted before any operation which changes service state.
func (t *Transaction) SetPhase(phase Phase) error {
	from := t.Journal.Phase
	if t.Journal.Committed || !(from == Prepared && (phase == Switching || phase == Metadata) || from == Switching && phase == Verifying && t.Journal.Activating) {
		return fmt.Errorf("invalid transaction transition %s → %s", from, phase)
	}
	return t.record(phase, t.Journal.Activating)
}

// Persist phase and owner together. A failed write must not advance the in-memory gate.
func (t *Transaction) record(phase Phase, activating bool) error {
	old := t.Journal
	t.Journal.Phase = phase
	t.Journal.Activating = activating
	t.Journal.OwnerPID = 0
	if activating {
		t.Journal.OwnerPID = os.Getpid()
	}
	if err := t.save(); err != nil {
		t.Journal = old
		return err
	}
	return nil
}
func (t *Transaction) MarkActivating() error {
	phase := t.Journal.Phase
	if phase == Prepared {
		phase = Switching
	}
	if t.Journal.Committed || phase != Switching && phase != RollingBack {
		return errors.New("transaction cannot start services in this phase")
	}
	return t.record(phase, true)
}
func (t *Transaction) ClearActivating() error { return t.record(t.Journal.Phase, false) }
func (t *Transaction) StartRollback() error {
	if t.Journal.Committed || t.Journal.Phase == Metadata {
		return errors.New("transaction cannot roll back services")
	}
	return t.record(RollingBack, false)
}
func (t *Transaction) FailRollback() error {
	if t.Journal.Phase != RollingBack || t.Journal.Committed {
		return errors.New("not rolling back")
	}
	return t.record(RecoveryFailed, false)
}
func (t *Transaction) Clean() error {
	if !validRoot(t.Dir) {
		return fmt.Errorf("unsafe transaction directory")
	}
	return os.RemoveAll(t.Dir)
}
