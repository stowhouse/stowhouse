package meta

import (
	"context"
	"fmt"
	"strings"
)

// MaxFolderCount is how far the files below a folder are counted: a
// repository can have millions, and counting reads an index entry for each.
const MaxFolderCount = 1000

// HostedFolderFilter selects one level of a hosted repository's files, read
// as folders: every "/" in a path ends the name of one (ADR 0103).
type HostedFolderFilter struct {
	Repo string
	// Folder is the level: "" for the root, else a path that ends in "/",
	// byte for byte as the files have it. "a//" is a folder without a name
	// in "a/".
	Folder string
	// After returns only what sorts after it: the Path of the last entry
	// of the page before. A folder's Path skips everything below it.
	After string
	// Limit caps the number of entries returned. Zero or negative means
	// DefaultArtifactLimit.
	Limit int
}

// HostedEntry is a file directly in a folder, or a folder in it.
type HostedEntry struct {
	// Path is the file's path, or the folder's, which ends in "/".
	Path string
	// Folder is whether it is a folder, of which only Files and More are
	// known.
	Folder bool
	// Files is how many files are below the folder, at any depth. It stops
	// at MaxFolderCount, and More is then set if there are others.
	Files int
	More  bool
	// File is the file, when Folder is false.
	File HostedFile
}

// HostedFolders reads the files of hosted repositories as folders.
type HostedFolders interface {
	// ListHostedFolder returns the entries of one level by Path in byte
	// order, files and folders together. It does not read the files below
	// the folders, except to count them up to MaxFolderCount. A folder
	// nothing is in has no entries. A Folder that is neither "" nor ends
	// in "/" is an error wrapping ErrInvalid.
	ListHostedFolder(ctx context.Context, f HostedFolderFilter) ([]HostedEntry, error)
}

// Start checks f and returns the least path that can be of its first entry.
func (f HostedFolderFilter) Start() (string, error) {
	if f.Folder != "" && !strings.HasSuffix(f.Folder, "/") {
		return "", fmt.Errorf("meta: list hosted folder: %w: folder %q does not end in \"/\"", ErrInvalid, f.Folder)
	}
	start := f.After
	switch {
	case start == "":
	case start != f.Folder && strings.HasSuffix(start, "/"):
		start = FolderEnd(start)
	default:
		// No text a column holds sorts between a path and this.
		start += "\x01"
	}
	return max(start, f.Folder), nil
}

// FolderEnd returns the least text that sorts after every path below
// folder, which ends in "/": "0" is the byte after "/".
func FolderEnd(folder string) string { return strings.TrimSuffix(folder, "/") + "0" }
