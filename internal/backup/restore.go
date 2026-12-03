package backup

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"vpskit/internal/model"
)

// RestoreAssets only writes previously absent, allowlisted assets on a fresh
// deployment. A full Read result or an assets-only map is accepted: the CLI
// removes both state entries so its transaction can apply the new server address.
// Service installation, certificate validation and state activation belong to main.
func RestoreAssets(p model.Paths, files map[string][]byte) (err error) {
	if err := validateFiles(files, false); err != nil {
		return err
	}
	if strings.TrimSpace(p.Etc) == "" || strings.TrimSpace(p.Data) == "" {
		return errors.New("restore requires explicit configuration and data roots")
	}
	for _, marker := range []string{p.State(), p.Applied(), p.Config(), filepath.Join(p.Etc, "running-state.json")} {
		if err := mustBeAbsent(marker); err != nil {
			return fmt.Errorf("restore requires a fresh installation: %w", err)
		}
	}
	names := fileNames(files)
	for _, name := range names {
		if err := mustBeAbsent(assetDestination(p, name)); err != nil {
			return err
		}
	}
	if len(names) == 0 {
		return nil
	}
	type targetRoot struct {
		root      *os.Root
		directory string
		created   []string
		files     []string
	}
	roots := make(map[string]*targetRoot)
	var createdAbsolute []string
	// Close handles after any local rollback. Only files/directories created by
	// this call are removed; no recursive deletion or overwrite is used.
	defer func() {
		if err != nil {
			var cleanup []error
			for _, r := range roots {
				for i := len(r.files) - 1; i >= 0; i-- {
					if e := r.root.Remove(r.files[i]); e != nil && !errors.Is(e, os.ErrNotExist) {
						cleanup = append(cleanup, e)
					}
				}
				for i := len(r.created) - 1; i >= 0; i-- {
					if e := r.root.Remove(r.created[i]); e != nil && !errors.Is(e, os.ErrNotExist) {
						cleanup = append(cleanup, e)
					}
				}
			}
			for _, r := range roots {
				r.root.Close()
			}
			for i := len(createdAbsolute) - 1; i >= 0; i-- {
				if e := os.Remove(createdAbsolute[i]); e != nil && !errors.Is(e, os.ErrNotExist) {
					cleanup = append(cleanup, e)
				}
			}
			err = errors.Join(append([]error{err}, cleanup...)...)
		} else {
			for _, r := range roots {
				r.root.Close()
			}
		}
	}()
	// Restore state markers last, and only when explicitly supplied by the caller.
	ordered := make([]string, 0, len(names))
	for _, name := range names {
		if name != "state.json" && name != "applied-state.json" {
			ordered = append(ordered, name)
		}
	}
	for _, name := range []string{"state.json", "applied-state.json"} {
		if _, ok := files[name]; ok {
			ordered = append(ordered, name)
		}
	}
	for _, name := range ordered {
		directory := p.Etc
		if strings.HasPrefix(name, "site/") {
			directory = p.Data
		}
		r := roots[directory]
		if r == nil {
			made, e := safeDirectories(directory, true)
			createdAbsolute = append(createdAbsolute, made...)
			if e != nil {
				return e
			}
			root, e := os.OpenRoot(directory)
			if e != nil {
				return e
			}
			r = &targetRoot{root: root, directory: directory}
			roots[directory] = r
		}
		made, e := rootParents(r.root, name, true)
		r.created = append(r.created, made...)
		if e != nil {
			return e
		}
		mode := os.FileMode(0600)
		if strings.HasPrefix(name, "site/") {
			mode = 0644
		}
		f, e := r.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if e != nil {
			return fmt.Errorf("restore refuses existing or unsafe asset: %w", e)
		}
		r.files = append(r.files, name)
		_, writeErr := io.Copy(f, bytes.NewReader(files[name]))
		if writeErr == nil {
			writeErr = f.Sync()
		}
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func assetDestination(p model.Paths, name string) string {
	if strings.HasPrefix(name, "site/") {
		return filepath.Join(p.Data, filepath.FromSlash(name))
	}
	return filepath.Join(p.Etc, filepath.FromSlash(name))
}

func mustBeAbsent(filename string) error {
	if _, err := safeDirectories(filepath.Dir(filename), false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if _, err := os.Lstat(filename); err == nil {
		return errors.New("restore target already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
