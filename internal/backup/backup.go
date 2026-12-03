// Package backup stores authenticated, bounded deployment snapshots. It never
// includes executable binaries, generated exports or service definitions.
package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
	"vpskit/internal/model"
)

const (
	magic           = "VPSKITB\n"
	formatVersion   = 1
	headerSize      = 65
	maxFileBytes    = 8 << 20
	maxStateBytes   = 1 << 20
	maxTotalBytes   = 64 << 20
	maxArchiveBytes = 66 << 20
	maxFiles        = 1024
	maxWalkEntries  = 2048
)

// Version 1: magic[8], version[1], KDF ID[1], log2(N)[1], r[1], p[1],
// random salt[32], GCM nonce[12], ciphertext length[8, big endian], ciphertext.
// The complete fixed header is GCM associated data. KDF parameters are fixed,
// validated before derivation, and never taken unchecked from an input file.
var kdfSlot = make(chan struct{}, 1)

func derive(ctx context.Context, password string, salt []byte) ([]byte, error) {
	select {
	case kdfSlot <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-kdfSlot }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key, err := scrypt.Key([]byte(password), salt, 1<<17, 8, 1, 32)
	if err != nil {
		return nil, fmt.Errorf("backup key derivation failed: %w", err)
	}
	if err := ctx.Err(); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

func passwordOK(password string) error {
	if len(password) == 0 || len(password) > 1024 {
		return errors.New("backup password must contain 1 to 1024 bytes")
	}
	return nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Create backs up the successfully applied snapshot. A byte-for-byte mismatch
// with editable state, or a state change during collection, aborts the backup.
// Passwords and plaintext assets are never written to a temporary file.
func Create(ctx context.Context, p model.Paths, destination, password string, includeToken bool) error {
	if !utf8.ValidString(password) || utf8.RuneCountInString(password) < 12 {
		return errors.New("new backup passwords require at least 12 Unicode characters")
	}
	if err := passwordOK(password); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := destinationAbsent(destination); err != nil {
		return err
	}
	applied, err := snapshot(ctx, p)
	if err != nil {
		return err
	}
	files, err := collect(ctx, p, applied, includeToken)
	if err != nil {
		return err
	}
	defer clearFiles(files)
	plain, err := pack(ctx, files)
	if err != nil {
		return err
	}
	defer clear(plain)
	header := make([]byte, headerSize)
	copy(header, magic)
	header[8] = formatVersion
	header[9] = 1
	header[10] = 17
	header[11] = 8
	header[12] = 1
	if _, err := rand.Read(header[13:57]); err != nil {
		return fmt.Errorf("backup randomness: %w", err)
	}
	binary.BigEndian.PutUint64(header[57:65], uint64(len(plain)+16))
	key, err := derive(ctx, password, header[13:45])
	if err != nil {
		return err
	}
	defer clear(key)
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}
	encrypted := gcm.Seal(nil, header[45:57], plain, header)
	defer clear(encrypted)
	current, err := snapshot(ctx, p)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, applied) {
		return errors.New("applied state changed while creating backup")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return publish(ctx, destination, header, encrypted)
}

// Read authenticates the entire envelope before parsing any archive entries.
// Neither KDF work, plaintext size, file count nor returned data is unbounded.
func Read(ctx context.Context, source, password string) (map[string][]byte, error) {
	if err := passwordOK(password); err != nil {
		return nil, err
	}
	f, info, err := openRegular(source, maxArchiveBytes+headerSize+16)
	if err != nil {
		return nil, fmt.Errorf("read backup: %w", err)
	}
	defer f.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	header := make([]byte, headerSize)
	if _, err := io.ReadFull(f, header); err != nil {
		return nil, errors.New("backup header is truncated")
	}
	length, err := checkHeader(header)
	if err != nil {
		return nil, err
	}
	if info.Size() != int64(headerSize)+int64(length) {
		return nil, errors.New("backup length does not match authenticated envelope")
	}
	encrypted := make([]byte, int(length))
	defer clear(encrypted)
	if _, err := io.ReadFull(contextReader{ctx, f}, encrypted); err != nil {
		return nil, fmt.Errorf("read encrypted backup: %w", err)
	}
	var trailing [1]byte
	if n, err := f.Read(trailing[:]); n != 0 || err != io.EOF {
		return nil, errors.New("backup has trailing data or changed while reading")
	}
	if err := unchanged(f, source, info); err != nil {
		return nil, err
	}
	key, err := derive(ctx, password, header[13:45])
	if err != nil {
		return nil, err
	}
	defer clear(key)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(encrypted[:0], header[45:57], encrypted, header)
	if err != nil {
		return nil, errors.New("backup authentication failed (wrong password or damaged archive)")
	}
	defer clear(plain)
	files, err := unpack(ctx, plain)
	if err != nil {
		return nil, err
	}
	if err := validateFiles(files, true); err != nil {
		clearFiles(files)
		return nil, err
	}
	return files, nil
}

func checkHeader(header []byte) (uint64, error) {
	if len(header) != headerSize || string(header[:8]) != magic || header[8] != formatVersion {
		return 0, errors.New("unsupported backup format or version")
	}
	if header[9] != 1 || header[10] != 17 || header[11] != 8 || header[12] != 1 {
		return 0, errors.New("unsupported backup key derivation parameters")
	}
	length := binary.BigEndian.Uint64(header[57:65])
	if length < 16 || length > maxArchiveBytes+16 {
		return 0, errors.New("backup ciphertext size exceeds limit or is invalid")
	}
	return length, nil
}

func snapshot(ctx context.Context, p model.Paths) ([]byte, error) {
	applied, err := readRegular(ctx, p.Applied(), maxStateBytes)
	if err != nil {
		return nil, fmt.Errorf("backup requires an applied-state snapshot: %w", err)
	}
	editable, err := readRegular(ctx, p.State(), maxStateBytes)
	if err != nil {
		return nil, fmt.Errorf("backup requires matching editable state: %w", err)
	}
	if !bytes.Equal(applied, editable) {
		return nil, errors.New("editable state differs from applied state; apply or discard pending changes before backup")
	}
	if err := validState(applied); err != nil {
		return nil, fmt.Errorf("invalid applied snapshot: %w", err)
	}
	return applied, nil
}

func validState(data []byte) error {
	if len(data) > maxStateBytes {
		return errors.New("state exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var state model.State
	if err := decoder.Decode(&state); err != nil {
		return errors.New("invalid state JSON")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("state contains trailing JSON")
	}
	if err := model.Validate(&state); err != nil {
		return errors.New("state validation failed")
	}
	return nil
}

func collect(ctx context.Context, p model.Paths, applied []byte, includeToken bool) (map[string][]byte, error) {
	files := map[string][]byte{"state.json": bytes.Clone(applied), "applied-state.json": bytes.Clone(applied)}
	success := false
	defer func() {
		if !success {
			clearFiles(files)
		}
	}()
	for name, source := range map[string]string{"tls/fullchain.pem": p.Cert(), "tls/privkey.pem": p.Key()} {
		b, err := readRegular(ctx, source, maxFileBytes)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		files[name] = b
	}
	if includeToken {
		b, err := readRegular(ctx, filepath.Join(p.Etc, "cloudflare-token"), maxFileBytes)
		if err == nil {
			files["cloudflare-token"] = b
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	for _, tree := range []struct{ path, prefix string }{{filepath.Join(p.Etc, "acme"), "acme"}, {filepath.Join(p.Data, "site"), "site"}} {
		if err := collectTree(ctx, tree.path, tree.prefix, files); err != nil {
			return nil, err
		}
	}
	if err := validateFiles(files, true); err != nil {
		return nil, err
	}
	success = true
	return files, nil
}

func pack(ctx context.Context, files map[string][]byte) ([]byte, error) {
	if err := validateFiles(files, true); err != nil {
		return nil, err
	}
	buffer := &limitedBuffer{limit: maxArchiveBytes}
	tw := tar.NewWriter(buffer)
	for _, name := range fileNames(files) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data := files[name]
		h := &tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func unpack(ctx context.Context, plain []byte) (map[string][]byte, error) {
	if len(plain) > maxArchiveBytes {
		return nil, errors.New("backup plaintext exceeds limit")
	}
	reader := bytes.NewReader(plain)
	tr := tar.NewReader(contextReader{ctx, reader})
	files := make(map[string][]byte)
	success := false
	defer func() {
		if !success {
			clearFiles(files)
		}
	}()
	aliases := make(map[string]bool)
	total := int64(0)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid backup archive: %w", err)
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			return nil, errors.New("backup links, directories and special entries are forbidden")
		}
		if len(h.PAXRecords) != 0 {
			for key := range h.PAXRecords {
				if key != "path" {
					return nil, errors.New("unsupported archive extension")
				}
			}
		}
		if err := assetName(h.Name); err != nil {
			return nil, err
		}
		alias := foldName(h.Name)
		if aliases[alias] {
			return nil, errors.New("duplicate backup entry")
		}
		aliases[alias] = true
		if len(files) >= maxFiles || h.Size < 0 || h.Size > maxFileBytes || total+h.Size > maxTotalBytes {
			return nil, errors.New("backup entry count or data size exceeds limit")
		}
		data := make([]byte, int(h.Size))
		if _, err := io.ReadFull(tr, data); err != nil {
			clear(data)
			return nil, err
		}
		total += h.Size
		files[h.Name] = data
	}
	// A second hidden tar archive after the end markers is not accepted.
	for reader.Len() > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b, _ := reader.ReadByte()
		if b != 0 {
			return nil, errors.New("backup contains nonzero data after tar end markers")
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	success = true
	return files, nil
}

type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		return 0, errors.New("backup archive exceeds size limit")
	}
	return b.Buffer.Write(p)
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}
func fileNames(files map[string][]byte) []string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
func clearFiles(files map[string][]byte) {
	for _, data := range files {
		clear(data)
	}
}
