package web

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"vpskit/internal/model"
)

const defaultPage = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Welcome</title><main><h1>Welcome</h1><p>Service available.</p></main></html>\n"

type siteHandler struct{ paths model.Paths }

func (h siteHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name, ok := sitePath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	dataRoot, err := os.OpenRoot(h.paths.Data)
	if errors.Is(err, os.ErrNotExist) {
		h.defaultOrNotFound(w, r)
		return
	}
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer dataRoot.Close()
	info, err := dataRoot.Lstat("site")
	if errors.Is(err, os.ErrNotExist) {
		h.defaultOrNotFound(w, r)
		return
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		http.NotFound(w, r)
		return
	}
	// Resolve site beneath an already-open Data root, so replacing site with a
	// symlink between Lstat and OpenRoot cannot escape the managed data tree.
	root, err := dataRoot.OpenRoot("site")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer root.Close()
	// Refuse symlinks even when they remain within site. Root.Open additionally
	// confines resolution under concurrent symlink/path changes.
	for i, parts := 0, strings.Split(name, "/"); i < len(parts); i++ {
		part := strings.Join(parts[:i+1], "/")
		info, err = root.Lstat(part)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && name == "index.html" {
				h.defaultOrNotFound(w, r)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		if info.Mode()&os.ModeSymlink != 0 {
			http.NotFound(w, r)
			return
		}
	}
	file, err := root.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	// Reject hard links to credential/configuration files outside the site.
	if privateFile(info, h.paths) {
		http.NotFound(w, r)
		return
	}
	if contentType := mime.TypeByExtension(filepath.Ext(name)); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	http.ServeContent(w, r, info.Name(), info.ModTime(), file)
}

func (siteHandler) defaultOrNotFound(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Del("Content-Length")
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, defaultPage)
	}
}

func sitePath(requestPath string) (string, bool) {
	if len(requestPath) == 0 || len(requestPath) > 2048 || requestPath[0] != '/' || strings.ContainsAny(requestPath, "\\:\x00") {
		return "", false
	}
	clean := path.Clean(requestPath)
	if requestPath != clean && requestPath != clean+"/" {
		return "", false
	}
	for _, part := range strings.Split(strings.Trim(requestPath, "/"), "/") {
		lower := strings.ToLower(part)
		if strings.HasPrefix(part, ".") || strings.TrimSpace(part) != part || strings.HasSuffix(part, ".") {
			return "", false
		}
		switch lower {
		case "exports", "tls", "backups", "backup", "credentials", "secrets", "cloudflare-token", "links.txt", "password.txt", "credentials.txt", "token.txt":
			return "", false
		}
	}
	name := strings.TrimPrefix(requestPath, "/")
	if name == "" || strings.HasSuffix(name, "/") {
		name += "index.html"
	}
	// Site assets only: do not serve state/config/key/database/archive formats,
	// even if an operator accidentally places exports inside the site tree.
	switch strings.ToLower(path.Ext(name)) {
	case ".html", ".htm", ".css", ".js", ".mjs", ".svg", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".avif", ".txt", ".xml", ".woff", ".woff2", ".ttf", ".otf", ".webm", ".mp4":
		return name, true
	}
	return "", false
}

// privateFile catches hard links to private trees without reading credentials.
func privateFile(info os.FileInfo, p model.Paths) bool {
	for _, directory := range []string{p.Data, p.Etc} {
		if directory == "" {
			continue
		}
		private, visited := false, 0
		err := filepath.WalkDir(directory, func(name string, entry os.DirEntry, err error) error {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			visited++
			if visited > 4096 {
				return errors.New("private tree exceeds inspection limit")
			}
			if name == filepath.Join(p.Data, "site") {
				return filepath.SkipDir
			}
			if entry.IsDir() {
				return nil
			}
			candidate, err := entry.Info()
			if err != nil {
				return err
			}
			if os.SameFile(info, candidate) {
				private = true
				return filepath.SkipAll
			}
			return nil
		})
		if err != nil || private {
			return true
		}
	}
	return false
}
