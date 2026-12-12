package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxHashBytes     = 8 << 20 // hash at most the first 8 MB of a file
	maxSnippetBytes  = 3000
	maxFilesPerWatch = 20000
	maxWalkDepth     = 12
)

// WatchSpec describes a group of files whose changes matter.
type WatchSpec struct {
	Category string   // cron, systemd, init, preload, shell, sshd, pam, hosts, web
	Kind     string   // persistence, integrity, web
	Globs    []string // files to watch
	Roots    []string // folders watched recursively (web roots)
	Exts     []string // for Roots: only files with these extensions
	Snippet  bool     // include a cleaned excerpt of the content
}

// fileFacts is what is known about one file at one moment.
type fileFacts struct {
	Path  string
	SHA   string
	Size  int64
	Mode  string
	Owner string
	MTime int64
}

func (f fileFacts) fingerprint() string {
	return f.SHA + "|" + strconv.FormatInt(f.Size, 10) + "|" + f.Mode + "|" + f.Owner
}

type hashEntry struct {
	mtime int64
	size  int64
	sha   string
}

// FileWatcher fingerprints files and remembers hashes between scans,
// so unchanged files are not read again.
type FileWatcher struct {
	cache map[string]hashEntry
}

func NewFileWatcher() *FileWatcher { return &FileWatcher{cache: map[string]hashEntry{}} }

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	digest := sha256.New()
	if _, err := io.Copy(digest, io.LimitReader(file, maxHashBytes)); err != nil {
		return "", err
	}

	return hex.EncodeToString(digest.Sum(nil)), nil
}

// Collect lists every file the spec covers. gaps counts paths that
// exist but could not be read; truncated says the file limit was hit.
func (w *FileWatcher) Collect(spec WatchSpec) (files map[string]fileFacts, gaps int, truncated bool) {
	files = map[string]fileFacts{}

	consider := func(path string) {
		if len(files) >= maxFilesPerWatch {
			truncated = true
			return
		}

		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return
		}

		cached, ok := w.cache[path]

		if !ok || cached.mtime != info.ModTime().UnixNano() || cached.size != info.Size() {
			sha, err := hashFile(path)
			if err != nil {
				if os.IsPermission(err) {
					gaps++
				}
				return
			}
			cached = hashEntry{mtime: info.ModTime().UnixNano(), size: info.Size(), sha: sha}
			w.cache[path] = cached
		}

		files[path] = fileFacts{
			Path: path, SHA: cached.sha, Size: info.Size(),
			Mode:  strconv.FormatUint(uint64(info.Mode().Perm()), 8),
			Owner: ownerName(info), MTime: info.ModTime().Unix(),
		}
	}

	for _, pattern := range spec.Globs {
		matches, _ := filepath.Glob(pattern)
		sort.Strings(matches)
		for _, match := range matches {
			consider(match)
		}
	}

	extensions := map[string]bool{}
	for _, ext := range spec.Exts {
		extensions[ext] = true
	}

	for _, root := range spec.Roots {
		rootDepth := strings.Count(filepath.Clean(root), string(filepath.Separator))

		_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				if os.IsPermission(err) {
					gaps++
				}
				if entry != nil && entry.IsDir() {
					return fs.SkipDir
				}
				return nil
			}

			if entry.IsDir() {
				if strings.Count(path, string(filepath.Separator))-rootDepth > maxWalkDepth {
					return fs.SkipDir
				}
				if entry.Name() == "node_modules" || entry.Name() == ".git" {
					return fs.SkipDir
				}
				return nil
			}

			name := strings.ToLower(entry.Name())
			if len(extensions) > 0 && !extensions[strings.ToLower(filepath.Ext(name))] && name != ".htaccess" {
				return nil
			}

			consider(path)
			return nil
		})
	}

	// Entries that vanished need not stay cached.
	if len(w.cache) > 4*maxFilesPerWatch {
		w.cache = map[string]hashEntry{}
	}

	return files, gaps, truncated
}

// excerpt returns a short, cleaned beginning of a text file. Binary
// files and unreadable ones give "".
func excerpt(path string, structured bool) (text string, binary bool) {
	file, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer file.Close()

	buffer := make([]byte, 16*1024)
	count, _ := io.ReadFull(file, buffer)
	buffer = buffer[:count]

	if strings.IndexByte(string(buffer), 0) >= 0 {
		return "", true
	}

	text = string(buffer)

	if structured {
		text = activeLines(text, maxSnippetBytes)
	} else {
		text = redactCommandLine(text)
	}

	if len(text) > maxSnippetBytes {
		text = text[:maxSnippetBytes]
	}

	return strings.ToValidUTF8(text, "?"), false
}

func (f fileFacts) modifiedAt() string { return time.Unix(f.MTime, 0).UTC().Format(time.RFC3339) }

// Specs

var webRoots = []string{"/var/www", "/srv/www", "/usr/share/nginx/html", "/srv/http"}

var webExtensions = []string{
	".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".phar",
	".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".cgi", ".pl", ".py", ".sh",
}

// defaultSpecs lists what SEER watches on a Linux server. homes are the
// home folders of accounts that can log in.
func defaultSpecs(homes []string, extraWeb []string) []WatchSpec {
	shellFiles := []string{"/etc/profile", "/etc/profile.d/*", "/etc/bash.bashrc", "/etc/environment"}
	userCron := []string{}
	systemdUser := []string{}

	for _, home := range homes {
		for _, name := range []string{".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout"} {
			shellFiles = append(shellFiles, filepath.Join(home, name))
		}
		systemdUser = append(systemdUser,
			filepath.Join(home, ".config/systemd/user/*.service"),
			filepath.Join(home, ".config/systemd/user/*.timer"))
	}

	userCron = append(userCron, "/var/spool/cron/crontabs/*", "/var/spool/cron/*")

	return []WatchSpec{
		{Category: "cron", Kind: "persistence", Snippet: true, Globs: append([]string{
			"/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*",
			"/etc/cron.weekly/*", "/etc/cron.monthly/*", "/etc/anacrontab",
		}, userCron...)},
		{Category: "systemd", Kind: "persistence", Snippet: true, Globs: append([]string{
			"/etc/systemd/system/*.service", "/etc/systemd/system/*.timer",
			"/etc/systemd/system/*.path", "/etc/systemd/system/*.socket",
		}, systemdUser...)},
		{Category: "init", Kind: "persistence", Snippet: true, Globs: []string{"/etc/rc.local", "/etc/init.d/*"}},
		{Category: "preload", Kind: "persistence", Snippet: true, Globs: []string{"/etc/ld.so.preload"}},
		{Category: "shell", Kind: "persistence", Snippet: true, Globs: shellFiles},
		{Category: "sshd", Kind: "integrity", Snippet: true, Globs: []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*"}},
		{Category: "pam", Kind: "integrity", Globs: []string{"/etc/pam.d/*", "/etc/security/access.conf"}},
		{Category: "hosts", Kind: "integrity", Snippet: true, Globs: []string{"/etc/hosts"}},
		{Category: "web", Kind: "web", Snippet: true, Exts: webExtensions,
			Roots: append(append([]string{}, webRoots...), extraWeb...)},
	}
}
