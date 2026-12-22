package intercept

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

var scriptInterpreter = regexp.MustCompile(`^(python[0-9.]*|bash|sh|zsh|fish|node|nodejs|ruby|perl|php|pwsh|powershell)$`)

type scriptReference struct {
	path, problem string
	direct        bool
}

// Only statically resolvable shell words are used. No environment expansion,
// command substitution, interpreter or shell is executed to discover a path.
func staticWord(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	return staticParts(w.Parts)
}

// staticCommandName is like staticWord, but also accepts the POSIX test
// builtin `[` as a command name. `[` is a valid executable name, while the
// wildcard guard in staticParts intentionally rejects brackets in paths.
func staticCommandName(w *syntax.Word) (string, bool) {
	if value, ok := staticWord(w); ok {
		return value, true
	}
	if w != nil && len(w.Parts) == 1 {
		if lit, ok := w.Parts[0].(*syntax.Lit); ok && (lit.Value == "[" || lit.Value == "[[") {
			return lit.Value, true
		}
	}
	return "", false
}
func staticParts(parts []syntax.WordPart) (string, bool) {
	var b strings.Builder
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "*?[]~\\") {
				return "", false
			}
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			if p.Dollar {
				return "", false
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			s, ok := staticParts(p.Parts)
			if !ok {
				return "", false
			}
			b.WriteString(s)
		default:
			return "", false
		}
	}
	return b.String(), true
}

func scriptReferences(command, dir string, depth int) []scriptReference {
	if depth > 4 {
		return []scriptReference{{problem: "nested shell commands exceed static parsing depth"}}
	}
	tree, err := syntax.NewParser().Parse(strings.NewReader(command), "review")
	if err != nil {
		return []scriptReference{{problem: "cannot statically parse shell command"}}
	}
	var refs []scriptReference
	add := func(word *syntax.Word, direct bool) {
		path, ok := staticWord(word)
		if !ok || path == "" {
			refs = append(refs, scriptReference{problem: "script path contains dynamic expansion; cannot determine the file"})
			return
		}
		if !filepath.IsAbs(path) {
			if dir == "" {
				refs = append(refs, scriptReference{path: path, problem: "working directory uncertain; cannot resolve relative script path"})
				return
			}
			path = filepath.Join(dir, path)
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			refs = append(refs, scriptReference{path: path, problem: "cannot resolve absolute path"})
			return
		}
		refs = append(refs, scriptReference{path: absolute, direct: direct})
	}
	// Walking the AST visits calls inside command substitutions as well, but not
	// string literals, comments or heredoc bodies. Function bodies/conditional cd
	// cannot establish a reliable working directory for subsequent calls.
	syntax.Walk(tree, func(node syntax.Node) bool {
		if _, ok := node.(*syntax.FuncDecl); ok {
			return false
		}
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok {
			return true
		}
		args := call.Args
		if len(args) == 0 {
			return true
		}
		name, ok := staticCommandName(args[0])
		if !ok {
			refs = append(refs, scriptReference{problem: "dynamic command entry; cannot determine whether a script runs"})
			return true
		}
		// Common transparent wrappers. Unknown wrapper flags are not evaluated.
		for len(args) > 1 && (name == "env" || name == "sudo" || name == "exec" || name == "timeout" || name == "nohup") {
			args = args[1:]
			if name == "timeout" && len(args) > 1 {
				args = args[1:]
			}
			for len(args) > 1 {
				v, literal := staticWord(args[0])
				if !literal || (!strings.HasPrefix(v, "-") && !(name == "env" && strings.Contains(v, "="))) {
					break
				}
				args = args[1:]
			}
			name, ok = staticCommandName(args[0])
			if !ok {
				refs = append(refs, scriptReference{problem: "wrapper command entry uncertain"})
				return true
			}
		}
		base := filepath.Base(name)
		if base == "cd" {
			if len(args) == 2 {
				path, known := staticWord(args[1])
				if known && path != "-" {
					if filepath.IsAbs(path) {
						dir = path
					} else if dir != "" {
						dir = filepath.Join(dir, path)
					}
				} else {
					dir = ""
				}
			} else {
				dir = ""
			}
			return true
		}
		if base == "source" || base == "." {
			if len(args) > 1 {
				add(args[1], false)
			} else {
				refs = append(refs, scriptReference{problem: "source is missing a script path"})
			}
			return true
		}
		if scriptInterpreter.MatchString(base) {
			shell := base == "bash" || base == "sh" || base == "zsh" || base == "fish"
			for i := 1; i < len(args); i++ {
				value, literal := staticWord(args[i])
				if !literal {
					add(args[i], false)
					return true
				}
				if value == "-c" || value == "-e" || value == "--eval" || value == "--print" || (shell && strings.HasPrefix(value, "-") && strings.Contains(value, "c")) {
					if shell && i+1 < len(args) {
						inline, known := staticWord(args[i+1])
						if known {
							refs = append(refs, scriptReferences(inline, dir, depth+1)...)
						} else {
							refs = append(refs, scriptReference{problem: "shell inline code cannot be captured"})
						}
					}
					return true
				}
				if value == "-m" {
					refs = append(refs, scriptReference{problem: "module invocation has no determinable local script file"})
					return true
				}
				if value == "-" {
					break
				}
				if value == "--" {
					continue
				}
				if strings.HasPrefix(value, "-") {
					if value == "-W" || value == "-X" || value == "--require" || value == "-r" {
						i++
					}
					continue
				}
				add(args[i], false)
				return true
			}
			for _, r := range stmt.Redirs {
				if r.Op == syntax.RdrIn {
					add(r.Word, false)
					return true
				}
				if r.Hdoc != nil || r.Op == syntax.WordHdoc {
					return true
				}
			}
			if len(args) > 1 || len(tree.Stmts) > 1 || strings.Contains(command, "|") {
				refs = append(refs, scriptReference{problem: "interpreter reads code from stdin; cannot capture a file snapshot"})
			}
			return true
		}
		if strings.Contains(name, "/") || knownScriptExtension(name) {
			add(args[0], true)
		}
		return true
	})
	return refs
}
func knownScriptExtension(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".sh", ".bash", ".zsh", ".fish", ".py", ".py3", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".rb", ".pl", ".php", ".ps1", ".lua":
		return true
	}
	return false
}

func captureScripts(workingDir, tool string, arguments json.RawMessage) ([]ReviewScript, string) {
	switch tool {
	case "Bash", "shell_open", "shell_send", "command", "script":
	default:
		return nil, "not_applicable"
	}
	var fields map[string]any
	if json.Unmarshal(arguments, &fields) != nil {
		return nil, "not_applicable"
	}
	key := "command"
	if tool == "shell_send" {
		key = "text"
	}
	command, _ := fields[key].(string)
	if strings.TrimSpace(command) == "" {
		for _, candidate := range []string{"script", "code", "cmd"} {
			if value, ok := fields[candidate].(string); ok {
				command = value
				break
			}
		}
	}
	if strings.TrimSpace(command) == "" {
		return nil, "not_applicable"
	}
	refs := scriptReferences(command, workingDir, 0)
	var files []ReviewScript
	seen := map[string]bool{}
	status := "complete"
	total := 0
	for _, ref := range refs {
		if seen[ref.path+ref.problem] {
			continue
		}
		seen[ref.path+ref.problem] = true
		file := ReviewScript{Path: ref.path, ReadError: ref.problem}
		if file.Path == "" {
			file.Path = "<undetermined script>"
		}
		if ref.problem != "" {
			status = "incomplete"
			files = append(files, file)
			continue
		}
		if len(files) >= 8 {
			files = append(files, ReviewScript{Path: file.Path, ReadError: "call references more than 8 script files"})
			status = "incomplete"
			break
		}
		content, err := readScript(ref.path)
		if err != nil {
			file.ReadError = err.Error()
			if strings.Contains(file.ReadError, "exceeds") {
				file.Truncated = true
			}
			status = "incomplete"
			files = append(files, file)
			continue
		}
		file.Bytes = int64(len(content))
		// A directly invoked native binary is not a script. Interpreters, however,
		// must never be permitted to execute an opaque/non-text file automatically.
		if ref.direct && (bytes.HasPrefix(content, []byte{0x7f, 'E', 'L', 'F'}) || bytes.HasPrefix(content, []byte{'M', 'Z'})) {
			continue
		}
		if tool == "shell_send" {
			file.ReadError = "interactive session may have changed directory or connected remotely; cannot confirm the local file is the executed script"
			status = "incomplete"
			files = append(files, file)
			continue
		}
		if !utf8.Valid(content) || bytes.ContainsRune(content, 0) {
			file.ReadError = "script is not valid UTF-8 text"
			status = "incomplete"
			files = append(files, file)
			continue
		}
		if len(content) > maxReviewScriptBytes || total+len(content) > maxReviewScriptBytes {
			file.ReadError = "script exceeds the 1 MiB total snapshot limit; partial content omitted"
			file.Truncated = true
			status = "incomplete"
			files = append(files, file)
			continue
		}
		hash := sha256.Sum256(content)
		file.SHA256 = fmt.Sprintf("%x", hash)
		file.Content = string(content)
		file.Complete = true
		total += len(content)
		files = append(files, file)
	}
	if len(files) == 0 {
		return nil, "not_applicable"
	}
	return files, status
}
func readScript(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if info.Size() > maxReviewScriptBytes {
		return nil, fmt.Errorf("script exceeds the 1 MiB snapshot limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxReviewScriptBytes+1))
}
