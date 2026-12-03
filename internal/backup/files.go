package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

var accountName = regexp.MustCompile(`^acme/account-[0-9a-f]{32}\.pem$`)

func foldName(name string) string { return strings.ToLower(name) }

func portablePath(name string) error {
	if !utf8.ValidString(name) || len(name) == 0 || len(name) > 240 || strings.ContainsAny(name, "\\:\x00?*<>|\"") || strings.HasPrefix(name, "/") || path.Clean(name) != name {
		return errors.New("unsafe backup asset path")
	}
	parts := strings.Split(name, "/")
	if len(parts) > 16 {
		return errors.New("backup asset path is too deep")
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return errors.New("unsafe backup path component")
		}
		for _, r := range part {
			if r < 32 || r == 127 {
				return errors.New("backup paths cannot contain control characters")
			}
		}
		base := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
		if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || (len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9') {
			return errors.New("reserved backup path component")
		}
	}
	return nil
}

func assetName(name string) error {
	if err := portablePath(name); err != nil {
		return err
	}
	switch name {
	case "state.json", "applied-state.json", "tls/fullchain.pem", "tls/privkey.pem", "cloudflare-token":
		return nil
	}
	if strings.HasPrefix(name, "site/") || accountName.MatchString(name) {
		return nil
	}
	return errors.New("asset is not permitted in a VPSKit backup")
}

func validateFiles(files map[string][]byte, requireState bool) error {
	if len(files) > maxFiles {
		return errors.New("backup contains too many files")
	}
	aliases := make(map[string]bool, len(files))
	total := int64(0)
	for name, data := range files {
		if err := assetName(name); err != nil {
			return err
		}
		alias := foldName(name)
		if aliases[alias] {
			return errors.New("duplicate or case-aliased asset")
		}
		aliases[alias] = true
		total += int64(len(data))
		if len(data) > maxFileBytes || total > maxTotalBytes {
			return errors.New("backup data size exceeds limit")
		}
	}
	for alias := range aliases {
		for parent := path.Dir(alias); parent != "."; parent = path.Dir(parent) {
			if aliases[parent] {
				return errors.New("asset file conflicts with a directory")
			}
		}
	}
	state, hasState := files["state.json"]
	applied, hasApplied := files["applied-state.json"]
	if requireState && !hasState {
		return errors.New("backup has no state snapshot")
	}
	if hasState != hasApplied {
		return errors.New("backup state snapshots must be present as a pair")
	}
	if hasState {
		if !bytes.Equal(state, applied) {
			return errors.New("backup state does not match applied snapshot")
		}
		if err := validState(applied); err != nil {
			return err
		}
	}
	_, hasCert := files["tls/fullchain.pem"]
	_, hasKey := files["tls/privkey.pem"]
	if hasCert != hasKey {
		return errors.New("backup certificate and key must be present as a pair")
	}
	return nil
}

// safeDirectories rejects links in every existing path component. Root-relative
// operations below additionally prevent path escapes during concurrent renames.
func safeDirectories(directory string, create bool) ([]string, error) {
	if strings.TrimSpace(directory) == "" {
		return nil, errors.New("empty filesystem root")
	}
	abs, err := filepath.Abs(directory)
	if err != nil {
		return nil, err
	}
	volume := filepath.VolumeName(abs)
	current := volume + string(filepath.Separator)
	tail := strings.TrimPrefix(abs, current)
	var made []string
	for _, part := range strings.Split(tail, string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) && create {
			if err := os.Mkdir(current, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return made, err
			} else if err == nil {
				made = append(made, current)
			}
			info, err = os.Lstat(current)
		}
		if err != nil {
			return made, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return made, errors.New("backup path has a linked or non-directory parent")
		}
	}
	return made, nil
}

func openDirectory(directory string, create bool) (*os.Root, error) {
	if _, err := safeDirectories(directory, create); err != nil {
		return nil, err
	}
	return os.OpenRoot(directory)
}

func rootParents(root *os.Root, name string, create bool) ([]string, error) {
	var made []string
	parent := path.Dir(filepath.ToSlash(name))
	if parent == "." {
		return made, nil
	}
	current := ""
	for _, part := range strings.Split(parent, "/") {
		current = path.Join(current, part)
		info, err := root.Lstat(current)
		if errors.Is(err, os.ErrNotExist) && create {
			if err := root.Mkdir(current, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return made, err
			} else if err == nil {
				made = append(made, current)
			}
			info, err = root.Lstat(current)
		}
		if err != nil {
			return made, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return made, errors.New("asset has a linked or non-directory parent")
		}
	}
	return made, nil
}

func openRootRegular(root *os.Root, name string, limit int64) (*os.File, os.FileInfo, error) {
	if _, err := rootParents(root, name, false); err != nil {
		return nil, nil, err
	}
	before, err := root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() || before.Size() < 0 || before.Size() > limit {
		return nil, nil, errors.New("backup input must be a bounded regular file without links")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, nil, err
	}
	after, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) || after.Size() != before.Size() {
		f.Close()
		return nil, nil, errors.New("backup input changed while opening")
	}
	if err := rejectHardlinks(f); err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, after, nil
}

func openRegular(filename string, limit int64) (*os.File, os.FileInfo, error) {
	root, err := openDirectory(filepath.Dir(filename), false)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	return openRootRegular(root, filepath.Base(filename), limit)
}

func unchanged(f *os.File, filename string, before os.FileInfo) error {
	if _, err := safeDirectories(filepath.Dir(filename), false); err != nil {
		return err
	}
	after, err := f.Stat()
	if err != nil {
		return err
	}
	current, err := os.Lstat(filename)
	if err != nil {
		return err
	}
	if !current.Mode().IsRegular() || !os.SameFile(before, after) || !os.SameFile(before, current) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || current.Size() != before.Size() || !current.ModTime().Equal(before.ModTime()) {
		return errors.New("backup input changed while reading")
	}
	return rejectHardlinks(f)
}

func readRegular(ctx context.Context, filename string, limit int64) ([]byte, error) {
	f, before, err := openRegular(filename, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(contextReader{ctx, f}, limit+1))
	if err != nil {
		clear(data)
		return nil, err
	}
	if int64(len(data)) > limit || int64(len(data)) != before.Size() {
		clear(data)
		return nil, errors.New("backup file exceeds limit or changed size")
	}
	if err := unchanged(f, filename, before); err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}

func collectTree(ctx context.Context, directory, prefix string, files map[string][]byte) error {
	root, err := openDirectory(directory, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	total := int64(0)
	for _, data := range files {
		total += int64(len(data))
	}
	entries := 0
	var walk func(string) error
	walk = func(directory string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if directory != "." {
			info, err := root.Lstat(directory)
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return errors.New("backup source has a linked directory")
			}
		}
		dir, err := root.Open(directory)
		if err != nil {
			return err
		}
		defer dir.Close()
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			// Read directory entries in fixed batches: directory size cannot force an
			// unbounded allocation before the entry-count limit has been checked.
			batch, readErr := dir.ReadDir(64)
			for _, entry := range batch {
				entries++
				if entries > maxWalkEntries {
					return errors.New("backup tree has too many entries")
				}
				name := path.Join(directory, entry.Name())
				archivePath := prefix + "/" + name
				if err := portablePath(archivePath); err != nil {
					return err
				}
				if entry.Type()&os.ModeSymlink != 0 {
					return errors.New("backup source contains a symbolic link")
				}
				if entry.IsDir() {
					if prefix == "acme" {
						return errors.New("unexpected ACME account subdirectory")
					}
					if err := walk(name); err != nil {
						return err
					}
					continue
				}
				if err := assetName(archivePath); err != nil {
					return err
				}
				if len(files) >= maxFiles {
					return errors.New("backup contains too many files")
				}
				remaining := min(int64(maxFileBytes), int64(maxTotalBytes)-total)
				f, before, err := openRootRegular(root, name, remaining)
				if err != nil {
					return err
				}
				data, dataErr := io.ReadAll(io.LimitReader(contextReader{ctx, f}, remaining+1))
				if dataErr == nil {
					after, statErr := f.Stat()
					current, pathErr := root.Lstat(name)
					if statErr != nil {
						dataErr = statErr
					} else if pathErr != nil {
						dataErr = pathErr
					} else if !current.Mode().IsRegular() || !os.SameFile(before, current) || int64(len(data)) > remaining || int64(len(data)) != before.Size() || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
						dataErr = errors.New("backup source changed or exceeds size limit")
					} else {
						dataErr = rejectHardlinks(f)
					}
				}
				closeErr := f.Close()
				if dataErr != nil {
					clear(data)
					return dataErr
				}
				if closeErr != nil {
					clear(data)
					return closeErr
				}
				total += int64(len(data))
				files[archivePath] = data
			}
			if readErr == io.EOF {
				return nil
			}
			if readErr != nil {
				return readErr
			}
		}
	}
	return walk(".")
}

func destinationAbsent(filename string) error {
	if strings.TrimSpace(filename) == "" {
		return errors.New("backup destination is empty")
	}
	if _, err := os.Lstat(filename); err == nil {
		return errors.New("backup destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func publish(ctx context.Context, destination string, header, encrypted []byte) error {
	root, err := openDirectory(filepath.Dir(destination), true)
	if err != nil {
		return err
	}
	defer root.Close()
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	temporary := ".backup-" + hex.EncodeToString(random[:])
	f, err := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(temporary)
	defer f.Close()
	for _, data := range [][]byte{header, encrypted} {
		if _, err := io.Copy(f, contextReader{ctx, bytes.NewReader(data)}); err != nil {
			return err
		}
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := root.Link(temporary, filepath.Base(destination)); err != nil {
		return fmt.Errorf("publish backup without overwrite: %w", err)
	}
	return nil
}
