package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// wafCookieJar persists WAF clearance/session cookies per task+host so a token
// harvested by one request (cf_clearance, anti-bot cookies session) is reused
// automatically by later WafHTTP calls and other workers without the model
// having to copy values around. Values are never logged; the file is 0600 and
// lives in the task workspace directory when one is available (memory only
// otherwise).
type wafCookieStore struct {
	mu  sync.Mutex
	mem map[string]map[string]string
}

var wafJar = &wafCookieStore{mem: map[string]map[string]string{}}

func wafJarFile(taskDir string) string {
	if strings.TrimSpace(taskDir) == "" {
		return ""
	}
	return filepath.Join(taskDir, "waf_cookies.json")
}

func wafIdentityFile(taskDir string) string {
	if strings.TrimSpace(taskDir) == "" {
		return ""
	}
	return filepath.Join(taskDir, "waf_identity.json")
}

func wafJarKey(taskID, host string) string {
	return strings.TrimSpace(taskID) + "|" + strings.ToLower(strings.TrimSpace(host))
}

func (s *wafCookieStore) loadFile(taskDir string) map[string]map[string]string {
	path := wafJarFile(taskDir)
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var data map[string]map[string]string
	if json.Unmarshal(raw, &data) != nil {
		return nil
	}
	return data
}

func (s *wafCookieStore) Load(taskID, host, taskDir string) map[string]string {
	key := wafJarKey(taskID, host)
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	if data := s.loadFile(taskDir); data != nil {
		for k, v := range data[key] {
			out[k] = v
		}
	}
	for k, v := range s.mem[key] {
		out[k] = v
	}
	return out
}

func (s *wafCookieStore) Merge(taskID, host, taskDir string, setCookies []string) int {
	if len(setCookies) == 0 {
		return 0
	}
	key := wafJarKey(taskID, host)
	changed := 0
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.mergeBaseLocked(key, taskDir)
	for _, line := range setCookies {
		name, value, remove, ok := parseSetCookieLine(line)
		if !ok {
			continue
		}
		if remove {
			if _, existed := cur[name]; existed {
				delete(cur, name)
				delete(s.mem[key], name)
				changed++
			}
			continue
		}
		if cur[name] != value {
			cur[name] = value
			changed++
		}
	}
	s.saveLocked(key, taskDir, cur)
	return changed
}

// MergeWafCookieMap stores an already-parsed cookie name/value map (for
// example cookies exported from the operator's shared browser) into the same
// per-task jar WafHTTP reads automatically.
func MergeWafCookieMap(taskID, host, taskDir string, cookies map[string]string) int {
	if len(cookies) == 0 {
		return 0
	}
	return wafJar.MergeMap(taskID, host, taskDir, cookies)
}

// MergeWafUA stores the exact User-Agent that earned an exported clearance so
// WafHTTP replays the cookie with the same UA (cf_clearance is UA+IP bound).
func MergeWafUA(taskID, host, taskDir, ua string) bool {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return false
	}
	key := wafJarKey(taskID, host)
	data := map[string]string{}
	if path := wafIdentityFile(taskDir); path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(raw, &data)
		}
	}
	if data[key] == ua {
		return false
	}
	data[key] = ua
	if path := wafIdentityFile(taskDir); path != "" {
		if raw, err := json.Marshal(data); err == nil {
			_ = os.WriteFile(path, raw, 0o600)
		}
	}
	return true
}

func LoadWafUA(taskID, host, taskDir string) string {
	path := wafIdentityFile(taskDir)
	if path == "" {
		return ""
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var data map[string]string
	if json.Unmarshal(raw, &data) != nil {
		return ""
	}
	return strings.TrimSpace(data[wafJarKey(taskID, host)])
}

func (s *wafCookieStore) MergeMap(taskID, host, taskDir string, cookies map[string]string) int {
	key := wafJarKey(taskID, host)
	changed := 0
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.mergeBaseLocked(key, taskDir)
	for name, value := range cookies {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if value == "" {
			if _, existed := cur[name]; existed {
				delete(cur, name)
				delete(s.mem[key], name)
				changed++
			}
			continue
		}
		if cur[name] != value {
			cur[name] = value
			changed++
		}
	}
	s.saveLocked(key, taskDir, cur)
	return changed
}

func (s *wafCookieStore) mergeBaseLocked(key, taskDir string) map[string]string {
	fileData := s.loadFile(taskDir)
	if fileData == nil {
		fileData = map[string]map[string]string{}
	}
	cur := fileData[key]
	if cur == nil {
		cur = map[string]string{}
	}
	for k, v := range s.mem[key] {
		if _, exists := cur[k]; !exists {
			cur[k] = v
		}
	}
	return cur
}

func (s *wafCookieStore) saveLocked(key, taskDir string, cur map[string]string) {
	fileData := s.loadFile(taskDir)
	if fileData == nil {
		fileData = map[string]map[string]string{}
	}
	fileData[key] = cur
	s.mem[key] = copyStringMap(cur)
	if path := wafJarFile(taskDir); path != "" {
		if raw, err := json.Marshal(fileData); err == nil {
			_ = os.WriteFile(path, raw, 0o600)
		}
	}
}

func (s *wafCookieStore) Clear(taskID, host, taskDir string) {
	key := wafJarKey(taskID, host)
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.mem, key)
	path := wafJarFile(taskDir)
	if path == "" {
		return
	}
	fileData := s.loadFile(taskDir)
	if fileData == nil {
		return
	}
	delete(fileData, key)
	if raw, err := json.Marshal(fileData); err == nil {
		_ = os.WriteFile(path, raw, 0o600)
	}
}

func copyStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// parseSetCookieLine extracts name=value and whether the cookie is being
// removed (empty value or Max-Age <= 0). Attributes are ignored otherwise.
func parseSetCookieLine(line string) (name, value string, remove, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", "", false, false
	}
	parts := strings.Split(line, ";")
	first := strings.TrimSpace(parts[0])
	eq := strings.Index(first, "=")
	if eq <= 0 {
		return "", "", false, false
	}
	name = strings.TrimSpace(first[:eq])
	value = strings.TrimSpace(first[eq+1:])
	if name == "" {
		return "", "", false, false
	}
	remove = value == "" || strings.EqualFold(value, "deleted")
	for _, attr := range parts[1:] {
		attr = strings.TrimSpace(attr)
		lower := strings.ToLower(attr)
		if strings.HasPrefix(lower, "max-age=") {
			age := strings.TrimSpace(attr[len("max-age="):])
			if age == "0" || strings.HasPrefix(age, "-") {
				remove = true
			}
		}
	}
	return name, value, remove, true
}

// sortedCookieNames is used by tests/telemetry only (never logs values).
func sortedCookieNames(m map[string]string) []string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
