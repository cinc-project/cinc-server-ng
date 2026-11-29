package repo

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// uploadedCookbookVersionFile is the file chef-zero writes into a cookbook
// it stores on disk; Chef's loader never treats it as part of the cookbook.
const uploadedCookbookVersionFile = ".uploaded-cookbook-version.json"

// chefignore is the ignore list Chef::Cookbook::Chefignore builds for a
// cookbook: the globs of the nearest chefignore file at or above the
// cookbook directory (the cookbook's own, else the cookbooks directory's,
// else the repo's, and so on up to the filesystem root). Only that one file
// applies; nearer files replace farther ones rather than adding to them.
type chefignore []string

// loadChefignore finds and parses the chefignore that applies to cbDir. A
// chefignore that is not a readable regular file (a directory, say) ignores
// nothing, as in Chef.
func loadChefignore(cbDir string) (chefignore, error) {
	dir, err := filepath.Abs(cbDir)
	if err != nil {
		return nil, err
	}
	for {
		path := filepath.Join(dir, "chefignore")
		if _, err := os.Lstat(path); err == nil {
			return parseChefignore(path), nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil, nil
		}
		dir = parent
	}
}

func parseChefignore(path string) chefignore {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var globs chefignore
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		// Ruby's String#strip; a blank line or one whose first non-blank
		// character is # is skipped (COMMENTS_AND_WHITESPACE).
		line := strings.Trim(sc.Text(), " \t\r\n\f\v\x00")
		if line == "" || line[0] == '#' {
			continue
		}
		globs = append(globs, line)
	}
	return globs
}

// ignored reports whether the cookbook-relative, slash-separated path rel
// matches any glob, as Chefignore#ignored? does with File.fnmatch?.
func (c chefignore) ignored(rel string) bool {
	for _, g := range c {
		if rubyFnmatch(g, rel) {
			return true
		}
	}
	return false
}

// rubyFnmatch is Ruby's File.fnmatch?(pattern, s) with no flags (the
// fnmatch_helper and bracket routines of Ruby's dir.c): * and ? match any
// character including /, ** is just *, there are no braces, a backslash
// escapes the next character, [...] and [!...]/[^...] are character
// classes, and a leading period in s is matched only by a literal period.
func rubyFnmatch(pattern, s string) bool {
	p, str := []rune(pattern), []rune(s)
	pi, si := 0, 0
	// unescape skips a backslash escape at i.
	unescape := func(i int) int {
		if i < len(p) && p[i] == '\\' {
			return i + 1
		}
		return i
	}
	if len(str) > 0 && str[0] == '.' {
		if u := unescape(0); u >= len(p) || p[u] != '.' {
			return false
		}
	}
	ptmp, stmp := -1, -1
	for {
		if pi < len(p) {
			switch p[pi] {
			case '*':
				for pi < len(p) && p[pi] == '*' {
					pi++
				}
				if unescape(pi) >= len(p) {
					return true
				}
				if si >= len(str) {
					return false
				}
				ptmp, stmp = pi, si
				continue
			case '?':
				if si >= len(str) {
					return false
				}
				pi++
				si++
				continue
			case '[':
				if si >= len(str) {
					return false
				}
				if next, ok := rubyBracket(p, pi+1, str[si]); ok {
					pi = next
					si++
					continue
				}
				goto failed
			}
		}
		// ordinary character
		pi = unescape(pi)
		if si >= len(str) {
			return pi >= len(p)
		}
		if pi >= len(p) {
			goto failed
		}
		if p[pi] == str[si] {
			pi++
			si++
			continue
		}
	failed:
		if ptmp >= 0 {
			pi = ptmp
			stmp++
			si = stmp
			continue
		}
		return false
	}
}

// rubyBracket matches c against the class starting at p[i] (just after the
// '['). It returns the index after the closing ']' and whether c is in the
// class; a class with no closing ']' never matches.
func rubyBracket(p []rune, i int, c rune) (int, bool) {
	if i >= len(p) {
		return 0, false
	}
	not := false
	if p[i] == '!' || p[i] == '^' {
		not = true
		i++
	}
	ok := false
	for {
		if i >= len(p) {
			return 0, false
		}
		if p[i] == ']' {
			break
		}
		t1 := i
		if p[t1] == '\\' {
			t1++
		}
		if t1 >= len(p) {
			return 0, false
		}
		i = t1 + 1
		if i >= len(p) {
			return 0, false
		}
		if p[i] == '-' && (i+1 >= len(p) || p[i+1] != ']') {
			t2 := i + 1
			if t2 < len(p) && p[t2] == '\\' {
				t2++
			}
			if t2 >= len(p) {
				return 0, false
			}
			i = t2 + 1
			if !ok && (p[t1] == c || p[t2] == c || (p[t1] <= c && c <= p[t2])) {
				ok = true
			}
			continue
		}
		if p[t1] == c {
			ok = true
		}
	}
	if ok == not {
		return 0, false
	}
	return i + 1, true
}
