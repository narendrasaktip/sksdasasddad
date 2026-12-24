package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// cve_intel answers CVE questions from three free public feeds. It needs no API
// key: CISA KEV (exploited in the wild), FIRST EPSS (exploit probability) and
// NVD (CVSS, description, references). NVD_API_KEY, when set, raises the NVD
// rate limit. Answers are cached in memory — KEV for a day, per-CVE entries for
// twelve hours — because parallel workers look up the same CVEs.
const (
	cveIntelKEVURL   = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	cveIntelEPSSURL  = "https://api.first.org/data/v1/epss"
	cveIntelNVDURL   = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	cveIntelKEVTTL   = 24 * time.Hour
	cveIntelEntryTTL = 12 * time.Hour
	cveIntelKEVRetry = 5 * time.Minute
	cveIntelMaxCVEs  = 5
)

// cveIntel holds the feed cache. One mutex guards cache state and serialises
// the fetch itself: lookups are rare and short, and the NVD throttle would be
// the only call that waits.
type cveIntel struct {
	mu      sync.Mutex
	kev     map[string]map[string]any
	kevAt   time.Time
	kevNext time.Time
	epss    map[string]map[string]any
	epssAt  map[string]time.Time
	nvd     map[string]map[string]any
	nvdAt   map[string]time.Time
	nvdNext time.Time

	client                  *http.Client
	kevURL, epssURL, nvdURL string
}

func newCVEIntel() *cveIntel {
	return &cveIntel{
		epss:    map[string]map[string]any{},
		epssAt:  map[string]time.Time{},
		nvd:     map[string]map[string]any{},
		nvdAt:   map[string]time.Time{},
		client:  &http.Client{Timeout: 20 * time.Second},
		kevURL:  cveIntelKEVURL,
		epssURL: cveIntelEPSSURL,
		nvdURL:  cveIntelNVDURL,
	}
}

var defaultCVEIntel = newCVEIntel()

// cveIntel is a read-only lookup shared by the planner and the workers.
func (t *ToolSet) cveIntel() actool.CoreTool {
	return readTool("cve_intel",
		"Look up CVE intelligence from three public feeds, no key needed: CISA KEV (listed = exploited in the wild, ransomware use, due date), FIRST EPSS (probability of exploitation in the next 30 days) and NVD (description, CVSS score/severity/vector, references). Use it to prioritise a version match from a banner or web_search before spending probes. Intel is third-party knowledge, never proof: only a live trigger makes a finding. Read-only.",
		obj(map[string]any{
			"cves": str("CVE id(s) to look up, comma- or space-separated, e.g. CVE-2024-3400; maximum 5"),
		}, "cves"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CVEs string `json:"cves"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			ids, err := parseCVEIDs(a.CVEs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"results": defaultCVEIntel.lookup(ctx, ids)})
		})
}

var cveIDRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

func parseCVEIDs(raw string) ([]string, error) {
	seen := map[string]bool{}
	var ids []string
	for _, f := range strings.FieldsFunc(strings.ToUpper(raw), func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
	}) {
		if f == "" || seen[f] {
			continue
		}
		if !cveIDRe.MatchString(f) {
			return nil, fmt.Errorf("invalid CVE id %q (want e.g. CVE-2024-3400)", f)
		}
		seen[f] = true
		ids = append(ids, f)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("cves is required")
	}
	if len(ids) > cveIntelMaxCVEs {
		return nil, fmt.Errorf("too many CVE ids (%d); maximum is %d per call", len(ids), cveIntelMaxCVEs)
	}
	return ids, nil
}

// lookup merges KEV, EPSS and NVD for each id. A feed that is down degrades to
// the remaining feeds (and stale cache when present), never fails the call.
func (c *cveIntel) lookup(ctx context.Context, ids []string) []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()

	if (c.kev == nil && now.After(c.kevNext)) || (c.kev != nil && now.Sub(c.kevAt) > cveIntelKEVTTL) {
		if kev, err := c.fetchKEV(ctx); err == nil {
			c.kev, c.kevAt = kev, now
		} else {
			c.kevNext = now.Add(cveIntelKEVRetry)
		}
	}

	var needEPSS []string
	for _, id := range ids {
		if _, ok := c.epss[id]; !ok || now.Sub(c.epssAt[id]) > cveIntelEntryTTL {
			needEPSS = append(needEPSS, id)
		}
	}
	if len(needEPSS) > 0 {
		if got, err := c.fetchEPSS(ctx, needEPSS); err == nil {
			for id, m := range got {
				c.epss[id], c.epssAt[id] = m, now
			}
		}
	}

	out := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		entry := map[string]any{"cve": id}
		if k, ok := c.kev[id]; ok {
			entry["kev"] = k
		} else if c.kev != nil {
			entry["kev"] = map[string]any{"listed": false}
		}
		if e, ok := c.epss[id]; ok {
			entry["epss"] = e
		}
		if _, ok := c.nvd[id]; !ok || now.Sub(c.nvdAt[id]) > cveIntelEntryTTL {
			if n, err := c.fetchNVD(ctx, id); err == nil {
				c.nvd[id], c.nvdAt[id] = n, now
			} else if _, cached := c.nvd[id]; !cached {
				entry["nvd_error"] = err.Error()
			}
		}
		if n, ok := c.nvd[id]; ok {
			entry["nvd"] = n
		}
		out = append(out, entry)
	}
	return out
}

func (c *cveIntel) getJSON(ctx context.Context, rawURL string, hdr map[string]string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ARTEX cve_intel")
	for k, val := range hdr {
		req.Header.Set(k, val)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(v)
}

func (c *cveIntel) fetchKEV(ctx context.Context) (map[string]map[string]any, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVEID         string `json:"cveID"`
			VendorProject string `json:"vendorProject"`
			Product       string `json:"product"`
			DateAdded     string `json:"dateAdded"`
			DueDate       string `json:"dueDate"`
			Ransomware    string `json:"knownRansomwareCampaignUse"`
			Action        string `json:"requiredAction"`
		} `json:"vulnerabilities"`
	}
	if err := c.getJSON(ctx, c.kevURL, nil, &doc); err != nil {
		return nil, err
	}
	m := make(map[string]map[string]any, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		m[strings.ToUpper(v.CVEID)] = map[string]any{
			"listed":          true,
			"vendor":          v.VendorProject,
			"product":         v.Product,
			"date_added":      v.DateAdded,
			"due_date":        v.DueDate,
			"ransomware":      v.Ransomware,
			"required_action": v.Action,
		}
	}
	return m, nil
}

// fetchEPSS queries every id in one request; the API accepts a comma list.
func (c *cveIntel) fetchEPSS(ctx context.Context, ids []string) (map[string]map[string]any, error) {
	var doc struct {
		Data []struct {
			CVE        string `json:"cve"`
			EPSS       string `json:"epss"`
			Percentile string `json:"percentile"`
			Date       string `json:"date"`
		} `json:"data"`
	}
	u := c.epssURL + "?cve=" + url.QueryEscape(strings.Join(ids, ","))
	if err := c.getJSON(ctx, u, nil, &doc); err != nil {
		return nil, err
	}
	out := make(map[string]map[string]any, len(doc.Data))
	for _, d := range doc.Data {
		score, _ := strconv.ParseFloat(d.EPSS, 64)
		pct, _ := strconv.ParseFloat(d.Percentile, 64)
		out[strings.ToUpper(d.CVE)] = map[string]any{
			"score": score, "percentile": pct, "date": d.Date,
		}
	}
	return out, nil
}

type nvdMetric struct {
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

func (c *cveIntel) fetchNVD(ctx context.Context, id string) (map[string]any, error) {
	key := strings.TrimSpace(os.Getenv("NVD_API_KEY"))
	gap := 6 * time.Second // NVD keyless limit: 5 requests / 30s
	hdr := map[string]string(nil)
	if key != "" {
		gap = 700 * time.Millisecond
		hdr = map[string]string{"apiKey": key}
	}
	if wait := time.Until(c.nvdNext); wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		}
	}
	c.nvdNext = time.Now().Add(gap)

	var doc struct {
		Vulnerabilities []struct {
			CVE struct {
				Published    string `json:"published"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics struct {
					V40 []nvdMetric `json:"cvssMetricV40"`
					V31 []nvdMetric `json:"cvssMetricV31"`
					V2  []nvdMetric `json:"cvssMetricV2"`
				} `json:"metrics"`
				References []struct {
					URL string `json:"url"`
				} `json:"references"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := c.getJSON(ctx, c.nvdURL+"?cveId="+url.QueryEscape(id), hdr, &doc); err != nil {
		return nil, err
	}
	if len(doc.Vulnerabilities) == 0 {
		return map[string]any{"found": false}, nil
	}
	v := doc.Vulnerabilities[0].CVE
	out := map[string]any{"found": true}
	for _, d := range v.Descriptions {
		if d.Lang == "en" {
			out["description"] = d.Value
			break
		}
	}
	for _, ms := range [][]nvdMetric{v.Metrics.V40, v.Metrics.V31, v.Metrics.V2} {
		if len(ms) == 0 {
			continue
		}
		out["cvss"] = ms[0].CVSSData.BaseScore
		if s := ms[0].CVSSData.BaseSeverity; s != "" {
			out["severity"] = s
		}
		if vec := ms[0].CVSSData.VectorString; vec != "" {
			out["vector"] = vec
		}
		break
	}
	if v.Published != "" {
		out["published"] = v.Published
	}
	var refs []string
	for _, r := range v.References {
		if len(refs) == 8 {
			break
		}
		refs = append(refs, r.URL)
	}
	if len(refs) > 0 {
		out["references"] = refs
	}
	return out, nil
}
