package api

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"sync"
)

//go:embed openapi.json
var openAPISpecJSON []byte

var (
	openAPIDocsOnce   sync.Once
	openAPIDocsHTML   []byte
	openAPIDocsErr    error
	openAPIMethodRank = map[string]int{
		"get":    0,
		"post":   1,
		"put":    2,
		"patch":  3,
		"delete": 4,
	}
)

type rawOpenAPISpec struct {
	OpenAPI    string                               `json:"openapi"`
	Info       rawOpenAPIInfo                       `json:"info"`
	Servers    []rawOpenAPIServer                   `json:"servers"`
	Tags       []rawOpenAPITag                      `json:"tags"`
	Paths      map[string]map[string]rawOpenAPIOp   `json:"paths"`
	Components rawOpenAPIComponents                 `json:"components"`
}

type rawOpenAPIInfo struct {
	Title       string `json:"title"`
	Version     string `json:"version"`
	Description string `json:"description"`
}

type rawOpenAPIServer struct {
	URL         string `json:"url"`
	Description string `json:"description"`
}

type rawOpenAPITag struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type rawOpenAPIComponents struct {
	Parameters map[string]rawOpenAPIParam    `json:"parameters"`
	Responses  map[string]rawOpenAPIResponse `json:"responses"`
}

type rawOpenAPIParam struct {
	Ref         string              `json:"$ref"`
	Name        string              `json:"name"`
	In          string              `json:"in"`
	Required    bool                `json:"required"`
	Description string              `json:"description"`
	Schema      rawOpenAPISchemaRef `json:"schema"`
}

type rawOpenAPIResponse struct {
	Ref         string `json:"$ref"`
	Description string `json:"description"`
}

type rawOpenAPISchemaRef struct {
	Ref    string `json:"$ref"`
	Type   string `json:"type"`
	Format string `json:"format"`
}

type rawOpenAPIOp struct {
	Tags          []string                      `json:"tags"`
	Summary       string                        `json:"summary"`
	Description   string                        `json:"description"`
	RequiredScope string                        `json:"x-required-scope"`
	Parameters    []rawOpenAPIParam             `json:"parameters"`
	RequestBody   *rawOpenAPIRequestBody        `json:"requestBody"`
	Responses     map[string]rawOpenAPIResponse `json:"responses"`
	Security      *[]map[string][]string        `json:"security"`
}

type rawOpenAPIRequestBody struct {
	Required bool                            `json:"required"`
	Content  map[string]rawOpenAPIMediaType  `json:"content"`
}

type rawOpenAPIMediaType struct {
	Schema rawOpenAPISchemaRef `json:"schema"`
}

type docsPageView struct {
	Title       string
	Version     string
	OpenAPI     string
	Description string
	Servers     []rawOpenAPIServer
	TagCount    int
	OpCount     int
	Groups      []docsTagGroup
}

type docsTagGroup struct {
	Anchor      string
	Name        string
	Description string
	Operations  []docsOperation
}

type docsOperation struct {
	Method       string
	MethodClass  string
	Path         string
	Summary      string
	Description  string
	Scope        string
	ScopeClass   string
	Public       bool
	RequestType  string
	RequestReq   bool
	Parameters   []docsParam
	Responses    []docsResp
}

type docsParam struct {
	Name        string
	In          string
	TypeLabel   string
	Required    bool
	Description string
}

type docsResp struct {
	Code        string
	CodeClass   string
	Description string
}

var openAPIDocsTmpl = template.Must(template.New("openapi_docs").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} — API Reference</title>
<style>
  :root {
    --bg: #0b1020;
    --surface: #121a2e;
    --surface-2: #18223b;
    --border: #253355;
    --text: #e6ecf8;
    --muted: #9aa9c9;
    --accent: #60a5fa;
    --get: #38bdf8;
    --post: #34d399;
    --patch: #fbbf24;
    --delete: #f87171;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.5;
  }
  header {
    border-bottom: 1px solid var(--border);
    background: var(--surface);
    padding: 2rem 1.5rem;
  }
  .container {
    max-width: 1120px;
    margin: 0 auto;
    padding: 0 1.5rem;
  }
  header .container { padding: 0; }
  h1 {
    margin: 0 0 0.5rem;
    font-size: 1.75rem;
    letter-spacing: -0.02em;
  }
  .meta-row {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
    align-items: center;
    margin-bottom: 1rem;
  }
  .pill {
    display: inline-block;
    padding: 0.2rem 0.55rem;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 600;
    border: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--muted);
  }
  .pill-accent {
    color: var(--accent);
    border-color: rgba(96, 165, 250, 0.4);
  }
  .desc {
    color: var(--muted);
    white-space: pre-wrap;
    margin: 0.75rem 0 1rem;
    font-size: 0.92rem;
  }
  .servers {
    display: flex;
    flex-wrap: wrap;
    gap: 0.75rem;
    margin-top: 0.75rem;
  }
  .server-item {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.45rem 0.75rem;
    font-size: 0.85rem;
  }
  .server-item code {
    font-family: var(--mono);
    color: var(--text);
  }
  .server-item span {
    color: var(--muted);
    margin-left: 0.5rem;
  }
  .header-links {
    margin-top: 1rem;
  }
  .header-links a {
    color: var(--accent);
    text-decoration: none;
    font-size: 0.88rem;
    font-weight: 600;
    border: 1px solid rgba(96, 165, 250, 0.4);
    padding: 0.35rem 0.7rem;
    border-radius: 6px;
  }
  .header-links a:hover { background: rgba(96, 165, 250, 0.12); }
  nav.tags {
    display: flex;
    flex-wrap: wrap;
    gap: 0.45rem;
    padding: 1.25rem 0;
    border-bottom: 1px solid var(--border);
  }
  nav.tags a {
    color: var(--text);
    text-decoration: none;
    font-size: 0.82rem;
    padding: 0.3rem 0.65rem;
    border-radius: 6px;
    background: var(--surface);
    border: 1px solid var(--border);
  }
  nav.tags a:hover { border-color: var(--accent); color: var(--accent); }
  main { padding-bottom: 4rem; }
  section.tag-group {
    margin-top: 2.25rem;
  }
  section.tag-group h2 {
    margin: 0 0 0.25rem;
    font-size: 1.25rem;
  }
  .tag-desc {
    color: var(--muted);
    margin: 0 0 1rem;
    font-size: 0.9rem;
  }
  article.op {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 1rem 1.15rem;
    margin-bottom: 0.9rem;
  }
  .op-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.6rem;
  }
  .method {
    font-family: var(--mono);
    font-size: 0.75rem;
    font-weight: 700;
    padding: 0.2rem 0.55rem;
    border-radius: 5px;
    text-transform: uppercase;
    color: #06101d;
    min-width: 64px;
    text-align: center;
  }
  .m-get { background: var(--get); }
  .m-post { background: var(--post); }
  .m-patch, .m-put { background: var(--patch); }
  .m-delete { background: var(--delete); }
  .op-path {
    font-family: var(--mono);
    font-size: 0.95rem;
    font-weight: 600;
    color: var(--text);
    word-break: break-all;
  }
  .scope {
    margin-left: auto;
    font-family: var(--mono);
    font-size: 0.72rem;
    padding: 0.15rem 0.5rem;
    border-radius: 999px;
    border: 1px solid var(--border);
    color: var(--muted);
  }
  .s-read { color: #38bdf8; border-color: rgba(56, 189, 248, 0.35); }
  .s-write { color: #fbbf24; border-color: rgba(251, 191, 36, 0.35); }
  .s-admin { color: #f87171; border-color: rgba(248, 113, 113, 0.35); }
  .s-agent { color: #34d399; border-color: rgba(52, 211, 153, 0.35); }
  .op-summary {
    margin: 0.55rem 0 0.2rem;
    font-weight: 600;
    font-size: 0.95rem;
  }
  .op-desc {
    margin: 0 0 0.75rem;
    color: var(--muted);
    font-size: 0.87rem;
  }
  .sub-title {
    font-size: 0.74rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    margin: 0.75rem 0 0.35rem;
    font-weight: 700;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.83rem;
  }
  th, td {
    text-align: left;
    padding: 0.35rem 0.5rem;
    border-top: 1px solid var(--border);
    vertical-align: top;
  }
  th {
    color: var(--muted);
    font-weight: 600;
    border-top: none;
  }
  td code {
    font-family: var(--mono);
    font-size: 0.8rem;
    color: var(--text);
  }
  .code-2xx { color: #34d399; font-weight: 700; }
  .code-4xx { color: #fbbf24; font-weight: 700; }
  .code-5xx { color: #f87171; font-weight: 700; }
  .req-flag { color: #f87171; font-weight: 600; font-size: 0.75rem; }
  footer {
    border-top: 1px solid var(--border);
    padding: 1.5rem 0;
    color: var(--muted);
    font-size: 0.82rem;
  }
</style>
</head>
<body>
<header>
  <div class="container">
    <div class="meta-row">
      <span class="pill pill-accent">OpenAPI {{.OpenAPI}}</span>
      <span class="pill">v{{.Version}}</span>
      <span class="pill">{{.TagCount}} groups</span>
      <span class="pill">{{.OpCount}} endpoints</span>
    </div>
    <h1>{{.Title}}</h1>
    <p class="desc">{{.Description}}</p>
    {{if .Servers}}
    <div class="servers">
      {{range .Servers}}
      <div class="server-item"><code>{{.URL}}</code><span>{{.Description}}</span></div>
      {{end}}
    </div>
    {{end}}
    <div class="header-links">
      <a href="/v1/openapi.json">Download openapi.json</a>
    </div>
  </div>
</header>
<div class="container">
  <nav class="tags" aria-label="API groups">
    {{range .Groups}}
    <a href="#{{.Anchor}}">{{.Name}}</a>
    {{end}}
  </nav>
  <main>
    {{range .Groups}}
    <section class="tag-group" id="{{.Anchor}}">
      <h2>{{.Name}}</h2>
      {{if .Description}}<p class="tag-desc">{{.Description}}</p>{{end}}
      {{range .Operations}}
      <article class="op">
        <div class="op-head">
          <span class="method {{.MethodClass}}">{{.Method}}</span>
          <span class="op-path">{{.Path}}</span>
          {{if .Public}}
          <span class="scope">public</span>
          {{else if .Scope}}
          <span class="scope {{.ScopeClass}}">scope: {{.Scope}}</span>
          {{end}}
        </div>
        {{if .Summary}}<div class="op-summary">{{.Summary}}</div>{{end}}
        {{if .Description}}<p class="op-desc">{{.Description}}</p>{{end}}
        {{if .RequestType}}
        <div class="sub-title">Request Body</div>
        <p class="op-desc"><code>{{.RequestType}}</code>{{if .RequestReq}} <span class="req-flag">(required)</span>{{end}}</p>
        {{end}}
        {{if .Parameters}}
        <div class="sub-title">Parameters</div>
        <table>
          <thead><tr><th>Name</th><th>In</th><th>Type</th><th>Description</th></tr></thead>
          <tbody>
            {{range .Parameters}}
            <tr>
              <td><code>{{.Name}}</code>{{if .Required}} <span class="req-flag">*</span>{{end}}</td>
              <td>{{.In}}</td>
              <td><code>{{.TypeLabel}}</code></td>
              <td>{{.Description}}</td>
            </tr>
            {{end}}
          </tbody>
        </table>
        {{end}}
        {{if .Responses}}
        <div class="sub-title">Responses</div>
        <table>
          <thead><tr><th>Status</th><th>Description</th></tr></thead>
          <tbody>
            {{range .Responses}}
            <tr>
              <td><span class="{{.CodeClass}}">{{.Code}}</span></td>
              <td>{{.Description}}</td>
            </tr>
            {{end}}
          </tbody>
        </table>
        {{end}}
      </article>
      {{end}}
    </section>
    {{end}}
  </main>
  <footer>
    Self-contained API reference generated from embedded OpenAPI {{.OpenAPI}} specification.
  </footer>
</div>
</body>
</html>
`))

func renderOpenAPIDocs() ([]byte, error) {
	openAPIDocsOnce.Do(func() {
		var spec rawOpenAPISpec
		if err := json.Unmarshal(openAPISpecJSON, &spec); err != nil {
			openAPIDocsErr = err
			return
		}
		page := buildDocsPageView(spec)
		var buf bytes.Buffer
		if err := openAPIDocsTmpl.Execute(&buf, page); err != nil {
			openAPIDocsErr = err
			return
		}
		openAPIDocsHTML = buf.Bytes()
	})
	return openAPIDocsHTML, openAPIDocsErr
}

func buildDocsPageView(spec rawOpenAPISpec) docsPageView {
	groupIndex := make(map[string]int, len(spec.Tags))
	groups := make([]docsTagGroup, 0, len(spec.Tags))
	for _, t := range spec.Tags {
		groupIndex[t.Name] = len(groups)
		groups = append(groups, docsTagGroup{
			Anchor:      "tag-" + slugifyTag(t.Name),
			Name:        t.Name,
			Description: t.Description,
		})
	}

	paths := make([]string, 0, len(spec.Paths))
	for p := range spec.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	opCount := 0
	for _, p := range paths {
		methodsMap := spec.Paths[p]
		methods := make([]string, 0, len(methodsMap))
		for m := range methodsMap {
			methods = append(methods, strings.ToLower(m))
		}
		sort.Slice(methods, func(i, j int) bool {
			ri, oki := openAPIMethodRank[methods[i]]
			rj, okj := openAPIMethodRank[methods[j]]
			if !oki {
				ri = 99
			}
			if !okj {
				rj = 99
			}
			if ri != rj {
				return ri < rj
			}
			return methods[i] < methods[j]
		})

		for _, m := range methods {
			rawOp := methodsMap[m]
			op := buildDocsOperation(spec.Components, m, p, rawOp)
			tagName := "Other"
			if len(rawOp.Tags) > 0 && rawOp.Tags[0] != "" {
				tagName = rawOp.Tags[0]
			}
			idx, ok := groupIndex[tagName]
			if !ok {
				idx = len(groups)
				groupIndex[tagName] = idx
				groups = append(groups, docsTagGroup{
					Anchor: "tag-" + slugifyTag(tagName),
					Name:   tagName,
				})
			}
			groups[idx].Operations = append(groups[idx].Operations, op)
			opCount++
		}
	}

	return docsPageView{
		Title:       spec.Info.Title,
		Version:     spec.Info.Version,
		OpenAPI:     spec.OpenAPI,
		Description: spec.Info.Description,
		Servers:     spec.Servers,
		TagCount:    len(groups),
		OpCount:     opCount,
		Groups:      groups,
	}
}

func buildDocsOperation(comp rawOpenAPIComponents, method, path string, raw rawOpenAPIOp) docsOperation {
	upperMethod := strings.ToUpper(method)
	isPublic := raw.Security != nil && len(*raw.Security) == 0

	var reqType string
	var reqRequired bool
	if raw.RequestBody != nil {
		reqRequired = raw.RequestBody.Required
		if mt, ok := raw.RequestBody.Content["application/json"]; ok {
			reqType = formatSchemaLabel(mt.Schema)
		}
	}

	params := make([]docsParam, 0, len(raw.Parameters))
	for _, p := range raw.Parameters {
		if p.Ref != "" {
			key := strings.TrimPrefix(p.Ref, "#/components/parameters/")
			if resolved, ok := comp.Parameters[key]; ok {
				p = resolved
			}
		}
		params = append(params, docsParam{
			Name:        p.Name,
			In:          p.In,
			TypeLabel:   formatSchemaLabel(p.Schema),
			Required:    p.Required,
			Description: p.Description,
		})
	}

	respCodes := make([]string, 0, len(raw.Responses))
	for code := range raw.Responses {
		respCodes = append(respCodes, code)
	}
	sort.Strings(respCodes)
	resps := make([]docsResp, 0, len(respCodes))
	for _, code := range respCodes {
		r := raw.Responses[code]
		if r.Ref != "" {
			key := strings.TrimPrefix(r.Ref, "#/components/responses/")
			if resolved, ok := comp.Responses[key]; ok {
				r = resolved
			}
		}
		resps = append(resps, docsResp{
			Code:        code,
			CodeClass:   statusCodeClass(code),
			Description: r.Description,
		})
	}

	return docsOperation{
		Method:      upperMethod,
		MethodClass: "m-" + method,
		Path:        path,
		Summary:     raw.Summary,
		Description: raw.Description,
		Scope:       raw.RequiredScope,
		ScopeClass:  scopeBadgeClass(raw.RequiredScope),
		Public:      isPublic,
		RequestType: reqType,
		RequestReq:  reqRequired,
		Parameters:  params,
		Responses:   resps,
	}
}

func formatSchemaLabel(s rawOpenAPISchemaRef) string {
	if s.Ref != "" {
		return strings.TrimPrefix(s.Ref, "#/components/schemas/")
	}
	if s.Type == "" {
		return "object"
	}
	if s.Format != "" {
		return s.Type + " (" + s.Format + ")"
	}
	return s.Type
}

func scopeBadgeClass(scope string) string {
	switch scope {
	case "read":
		return "s-read"
	case "write":
		return "s-write"
	case "admin":
		return "s-admin"
	case "agent":
		return "s-agent"
	default:
		return ""
	}
}

func statusCodeClass(code string) string {
	switch {
	case strings.HasPrefix(code, "2"):
		return "code-2xx"
	case strings.HasPrefix(code, "4"):
		return "code-4xx"
	case strings.HasPrefix(code, "5"):
		return "code-5xx"
	default:
		return ""
	}
}

func slugifyTag(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	lastDash := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

// handleOpenAPIJSON serves the embedded OpenAPI 3.1.0 specification document.
func (s *Server) handleOpenAPIJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(openAPISpecJSON)
}

// handleOpenAPIDocs serves a self-contained, CSP-locked HTML API reference page.
func (s *Server) handleOpenAPIDocs(w http.ResponseWriter, r *http.Request) {
	htmlBytes, err := renderOpenAPIDocs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to render api documentation")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(htmlBytes)
}
