package cert

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"vpskit/internal/model"
)

const maxPEMSize = 2 * 1024 * 1024
const journalName = ".vpskit-pair-rollback.json"

// A regular-file TLS pair cannot be replaced with a single rename. Persist the
// old bytes before replacing either file, then remove the journal as the commit
// point. Recovery is idempotent even if another crash interrupts the rollback.
// A running TLS consumer must keep its previous cached pair on a load error;
// after a process crash Ensure/Validate must run before starting that consumer.
type pairJournal struct {
	Version     int
	CertExists  bool
	KeyExists   bool
	Certificate []byte
	Key         []byte
}

func readRegular(path string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular file, not a symlink", path)
	}
	if before.Size() > limit {
		return nil, fmt.Errorf("%s is too large", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, fmt.Errorf("%s changed while opening", path)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is too large", path)
	}
	return data, nil
}

func requirePrivate(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular secret file", path)
	}
	// Windows does not represent NTFS ACLs in Unix mode bits; production Linux
	// enforces owner-only access. Secrets written here always request mode 0600.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s must have owner-only permissions (0600)", path)
	}
	return nil
}

func syncDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refuse to replace non-regular file %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".vpskit-write-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() { file.Close(); os.Remove(temporary) }()
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func journalPath(p model.Paths) string { return filepath.Join(filepath.Dir(p.Cert()), journalName) }

func recoverPair(p model.Paths) error {
	path := journalPath(p)
	data, err := readRegular(path, 6*1024*1024)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read TLS rollback journal: %w", err)
	}
	if err := requirePrivate(path); err != nil {
		return err
	}
	var journal pairJournal
	if err := json.Unmarshal(data, &journal); err != nil {
		return errors.New("invalid TLS rollback journal")
	}
	if journal.Version != 1 || len(journal.Certificate) > maxPEMSize || len(journal.Key) > maxPEMSize ||
		!journal.CertExists && len(journal.Certificate) != 0 || !journal.KeyExists && len(journal.Key) != 0 {
		return errors.New("invalid TLS rollback journal")
	}
	restore := func(path string, existed bool, data []byte, mode os.FileMode) error {
		if existed {
			return atomicWrite(path, data, mode)
		}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refuse to remove non-regular file %s", path)
		}
		return os.Remove(path)
	}
	certErr := restore(p.Cert(), journal.CertExists, journal.Certificate, 0644)
	keyErr := restore(p.Key(), journal.KeyExists, journal.Key, 0600)
	if err := errors.Join(certErr, keyErr); err != nil {
		return fmt.Errorf("restore interrupted TLS activation: %w", err)
	}
	if err := syncDirectory(filepath.Dir(p.Cert())); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func activatePair(p model.Paths, chain, key []byte) error {
	return activatePairWithWrite(p, chain, key, atomicWrite)
}

// writer is a per-call test seam for failures between the two renames.
func activatePairWithWrite(p model.Paths, chain, key []byte, writer func(string, []byte, os.FileMode) error) error {
	if len(chain) == 0 || len(key) == 0 || len(chain) > maxPEMSize || len(key) > maxPEMSize {
		return errors.New("invalid TLS pair size")
	}
	if err := os.MkdirAll(filepath.Dir(p.Cert()), 0700); err != nil {
		return err
	}
	if err := recoverPair(p); err != nil {
		return err
	}
	journal := pairJournal{Version: 1}
	readOld := func(path string, data *[]byte, exists *bool) error {
		old, err := readRegular(path, maxPEMSize)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		*data, *exists = old, true
		return nil
	}
	if err := readOld(p.Cert(), &journal.Certificate, &journal.CertExists); err != nil {
		return err
	}
	if err := readOld(p.Key(), &journal.Key, &journal.KeyExists); err != nil {
		return err
	}
	data, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	if err := atomicWrite(journalPath(p), data, 0600); err != nil {
		return err
	}
	rollback := func(cause error) error { return errors.Join(cause, recoverPair(p)) }
	if err := writer(p.Cert(), chain, 0644); err != nil {
		return rollback(fmt.Errorf("activate certificate: %w", err))
	}
	if err := writer(p.Key(), key, 0600); err != nil {
		return rollback(fmt.Errorf("activate private key: %w", err))
	}
	if err := os.Remove(journalPath(p)); err != nil {
		return rollback(fmt.Errorf("commit TLS pair: %w", err))
	}
	return syncDirectory(filepath.Dir(p.Cert()))
}
