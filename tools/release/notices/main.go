// Command notices writes the third-party notices for an openrex binary: the
// license of the Go standard library, of every module linked into the
// binary, of the native libraries linked into it and of the web client's
// bundled code.
//
//	go run ./tools/release/notices -o NOTICES [-web web/dist] -native DIR BINARY
//
// It reads the module list from the binary's build information, finds each
// module in the module cache (downloading it if needed) and fails if a
// module has no license file. Each directory in the -native directory is one
// native component, whose files are its licenses (tools/ghostty/build.sh
// writes them next to the library it builds). Run it from the openrex module
// root with the Go toolchain that built the binary.
package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

func main() {
	out := flag.String("o", "NOTICES", "the file to write")
	web := flag.String("web", "web/dist", "the built web client, whose LICENSE-*.txt files are included")
	native := flag.String("native", "", "a directory of native components, each a directory of its license files")
	flag.Parse()
	if flag.NArg() != 1 || *native == "" {
		fmt.Fprintln(os.Stderr, "usage: notices -o FILE [-web DIR] -native DIR BINARY")
		os.Exit(2)
	}
	if err := run(flag.Arg(0), *web, *native, *out); err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
}

// A section is one component and the license files that cover it.
type section struct {
	title string
	files []string
}

func run(binary, web, native, out string) error {
	info, err := buildinfo.ReadFile(binary)
	if err != nil {
		return err
	}
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return fmt.Errorf("go env GOROOT: %w", err)
	}
	sections := []section{{"Go standard library " + info.GoVersion, []string{filepath.Join(strings.TrimSpace(string(goroot)), "LICENSE")}}}

	mods, err := modules(info)
	if err != nil {
		return err
	}
	for _, m := range mods {
		files, err := licenseFiles(m.dir)
		if err != nil {
			return fmt.Errorf("%s: %w", m.title, err)
		}
		sections = append(sections, section{m.title, files})
	}

	components, err := os.ReadDir(native)
	if err != nil {
		return err
	}
	for _, c := range components {
		if !c.IsDir() {
			continue
		}
		files, err := filepath.Glob(filepath.Join(native, c.Name(), "*"))
		if err != nil {
			return err
		}
		if len(files) == 0 {
			return fmt.Errorf("no license file for %s in %s", c.Name(), native)
		}
		sort.Strings(files)
		sections = append(sections, section{c.Name(), files})
	}

	webFiles, err := filepath.Glob(filepath.Join(web, "LICENSE-*.txt"))
	if err != nil {
		return err
	}
	if len(webFiles) == 0 {
		return fmt.Errorf("no LICENSE-*.txt in %s; build the web client first", web)
	}
	sort.Strings(webFiles)
	for _, f := range webFiles {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "LICENSE-"), ".txt")
		sections = append(sections, section{name + " (web client)", []string{f}})
	}

	var b bytes.Buffer
	goos, goarch := setting(info, "GOOS"), setting(info, "GOARCH")
	fmt.Fprintf(&b, "Third-party notices for openrex (%s/%s)\n\n", goos, goarch)
	fmt.Fprintf(&b, "openrex itself is dedicated to the public domain under CC0 1.0 (see LICENSE).\n")
	fmt.Fprintf(&b, "It includes the following third-party software, under these licenses.\n")
	rule := strings.Repeat("=", 78)
	for _, s := range sections {
		for _, f := range s.files {
			text, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "\n%s\n%s: %s\n%s\n\n", rule, s.title, filepath.Base(f), rule)
			b.Write(bytes.TrimRight(text, "\n"))
			b.WriteByte('\n')
		}
	}
	return os.WriteFile(out, b.Bytes(), 0o644)
}

func setting(info *buildinfo.BuildInfo, key string) string {
	for _, s := range info.Settings {
		if s.Key == key {
			return s.Value
		}
	}
	return "unknown"
}

type module struct {
	title string // path and version, as the binary names it
	dir   string
}

// modules finds the source directory of each module linked into the binary.
func modules(info *buildinfo.BuildInfo) ([]module, error) {
	var mods []module
	var download []string // path@version for each module from the module cache
	index := map[string]int{}
	for _, d := range info.Deps {
		m := d
		title := d.Path + " " + d.Version
		if d.Replace != nil {
			m = d.Replace
			title += " => " + m.Path + " " + m.Version
		}
		if m.Version == "" {
			// Replaced by a directory, relative to the main module.
			mods = append(mods, module{title: strings.TrimSpace(title), dir: m.Path})
			continue
		}
		key := m.Path + "@" + m.Version
		index[key] = len(mods)
		mods = append(mods, module{title: title})
		download = append(download, key)
	}
	if len(download) == 0 {
		return mods, nil
	}
	var stderr bytes.Buffer
	cmd := exec.Command("go", append([]string{"mod", "download", "-json"}, download...)...)
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	dec := json.NewDecoder(bytes.NewReader(stdout))
	for {
		var r struct{ Path, Version, Dir, Error string }
		if derr := dec.Decode(&r); derr == io.EOF {
			break
		} else if derr != nil {
			return nil, fmt.Errorf("go mod download: %v\n%s", derr, stderr.Bytes())
		}
		if r.Error != "" {
			return nil, fmt.Errorf("go mod download %s@%s: %s", r.Path, r.Version, r.Error)
		}
		if i, ok := index[r.Path+"@"+r.Version]; ok {
			mods[i].dir = r.Dir
		}
	}
	if err != nil {
		return nil, fmt.Errorf("go mod download: %v\n%s", err, stderr.Bytes())
	}
	for _, m := range mods {
		if m.dir == "" {
			return nil, fmt.Errorf("go mod download did not report %s", m.title)
		}
	}
	return mods, nil
}

// licenseFiles lists the license and notice files at the root of dir. At
// least one must be a license, not only a NOTICE or PATENTS file.
func licenseFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	licensed := false
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		name := strings.ToUpper(e.Name())
		switch filepath.Ext(name) {
		case ".GO", ".S", ".C", ".H", ".SH", ".PY", ".JS", ".JSON", ".YML", ".YAML", ".TMPL":
			continue // code that only has license in its name, such as license_test.go
		}
		base := name
		if i := strings.IndexAny(base, ".-_"); i >= 0 {
			base = base[:i]
		}
		switch base {
		case "LICENSE", "LICENCE", "COPYING", "UNLICENSE", "COPYRIGHT":
			licensed = true
		case "NOTICE", "PATENTS":
		default:
			continue
		}
		files = append(files, filepath.Join(dir, e.Name()))
	}
	if !licensed {
		return nil, errors.New("no license file in " + dir)
	}
	sort.Strings(files)
	return files, nil
}
