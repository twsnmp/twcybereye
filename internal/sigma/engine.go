package sigma

import (
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"
)

//go:embed rules/*.yml
var embeddedRulesFS embed.FS

// Engine evaluates normalized event field maps against pre-compiled Sigma rules.
// It supports lock-free hot-reloading via atomic.Pointer.
type Engine struct {
	externalDir string
	state       atomic.Pointer[compiledRuleSet]
}

type compiledRuleSet struct {
	rules    []*compiledRule
	warnings []string
}

type compiledRule struct {
	id         string
	title      string
	level      string
	tags       []string
	selections map[string]compiledSelection
	condition  condNode
}

type compiledSelection struct {
	branches [][]fieldMatcher // OR of branches; each branch is AND of fieldMatchers
}

type fieldMatcher struct {
	field      string // empty string means match against any field value (keyword search)
	requireAll bool
	mode       matchMode
	values     []string
	regexes    []*regexp.Regexp
}

type matchMode int

const (
	modeExact matchMode = iota
	modeContains
	modeStartsWith
	modeEndsWith
	modeRegex
)

// NewEngine loads embedded Sigma rules and optional external rules from externalDir.
func NewEngine(externalDir string) (*Engine, error) {
	e := &Engine{externalDir: externalDir}
	if err := e.Reload(); err != nil {
		return nil, err
	}
	return e, nil
}

// Reload re-reads embedded and external Sigma rules and atomically swaps the active rule set.
// Invalid YAML files are skipped and recorded in Warnings().
func (e *Engine) Reload() error {
	rs := &compiledRuleSet{}

	// 1. Load embedded rules.
	entries, err := fs.ReadDir(embeddedRulesFS, "rules")
	if err != nil {
		return fmt.Errorf("read embedded sigma rules: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !isYAMLFile(entry.Name()) {
			continue
		}
		data, err := embeddedRulesFS.ReadFile("rules/" + entry.Name())
		if err != nil {
			rs.warnings = append(rs.warnings, fmt.Sprintf("embedded %s: %v", entry.Name(), err))
			continue
		}
		cr, err := parseAndCompileRule(data)
		if err != nil {
			rs.warnings = append(rs.warnings, fmt.Sprintf("embedded %s: %v", entry.Name(), err))
			continue
		}
		rs.rules = append(rs.rules, cr)
	}

	// 2. Load external rules directory if configured.
	if e.externalDir != "" {
		walkErr := filepath.WalkDir(e.externalDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				rs.warnings = append(rs.warnings, fmt.Sprintf("walk %s: %v", p, err))
				return nil
			}
			if d.IsDir() || !isYAMLFile(d.Name()) {
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				rs.warnings = append(rs.warnings, fmt.Sprintf("read %s: %v", p, err))
				return nil
			}
			cr, err := parseAndCompileRule(data)
			if err != nil {
				rs.warnings = append(rs.warnings, fmt.Sprintf("invalid sigma rule %s: %v", p, err))
				return nil
			}
			rs.rules = append(rs.rules, cr)
			return nil
		})
		if walkErr != nil {
			rs.warnings = append(rs.warnings, fmt.Sprintf("walk dir %s: %v", e.externalDir, walkErr))
		}
	}

	e.state.Store(rs)
	return nil
}

// RuleCount returns the number of active compiled Sigma rules.
func (e *Engine) RuleCount() int {
	rs := e.state.Load()
	if rs == nil {
		return 0
	}
	return len(rs.rules)
}

// Warnings returns any non-fatal warnings encountered during the last load/reload.
func (e *Engine) Warnings() []string {
	rs := e.state.Load()
	if rs == nil {
		return nil
	}
	out := make([]string, len(rs.warnings))
	copy(out, rs.warnings)
	return out
}

// Evaluate checks all compiled rules against the event fields and returns all matches.
func (e *Engine) Evaluate(fields map[string]any) []Match {
	rs := e.state.Load()
	if rs == nil || len(rs.rules) == 0 {
		return nil
	}

	// Pre-normalize field strings once per event.
	norm := make(map[string][]string, len(fields))
	var allVals []string
	for k, v := range fields {
		strs := valueToStrings(v)
		if len(strs) == 0 {
			continue
		}
		lk := strings.ToLower(k)
		norm[lk] = strs
		allVals = append(allVals, strs...)
	}

	var matches []Match
	for _, r := range rs.rules {
		if r.matches(norm, allVals) {
			matches = append(matches, Match{
				RuleID: r.id,
				Title:  r.title,
				Level:  r.level,
				Tags:   r.tags,
			})
		}
	}
	return matches
}

func (r *compiledRule) matches(norm map[string][]string, allVals []string) bool {
	cache := make(map[string]bool, len(r.selections))
	evalSel := func(name string) bool {
		if v, ok := cache[name]; ok {
			return v
		}
		sel, ok := r.selections[name]
		if !ok {
			cache[name] = false
			return false
		}
		res := sel.matches(norm, allVals)
		cache[name] = res
		return res
	}
	return r.condition.eval(evalSel, r.selections)
}

func (s compiledSelection) matches(norm map[string][]string, allVals []string) bool {
	for _, branch := range s.branches {
		branchOK := true
		for _, m := range branch {
			if !m.matches(norm, allVals) {
				branchOK = false
				break
			}
		}
		if branchOK {
			return true
		}
	}
	return false
}

func (m fieldMatcher) matches(norm map[string][]string, allVals []string) bool {
	var candidates []string
	if m.field == "" {
		candidates = allVals
	} else {
		candidates = norm[m.field]
	}
	if len(candidates) == 0 {
		return false
	}

	if m.mode == modeRegex {
		if m.requireAll {
			for _, re := range m.regexes {
				matched := false
				for _, c := range candidates {
					if re.MatchString(c) {
						matched = true
						break
					}
				}
				if !matched {
					return false
				}
			}
			return true
		}
		for _, re := range m.regexes {
			for _, c := range candidates {
				if re.MatchString(c) {
					return true
				}
			}
		}
		return false
	}

	matchOne := func(candidate, pattern string) bool {
		lc := strings.ToLower(candidate)
		lp := strings.ToLower(pattern)
		switch m.mode {
		case modeContains:
			return strings.Contains(lc, lp)
		case modeStartsWith:
			return strings.HasPrefix(lc, lp)
		case modeEndsWith:
			return strings.HasSuffix(lc, lp)
		default:
			return lc == lp
		}
	}

	if m.requireAll {
		for _, pat := range m.values {
			matched := false
			for _, c := range candidates {
				if matchOne(c, pat) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
		return true
	}

	for _, pat := range m.values {
		for _, c := range candidates {
			if matchOne(c, pat) {
				return true
			}
		}
	}
	return false
}

func parseAndCompileRule(data []byte) (*compiledRule, error) {
	var rule Rule
	if err := yaml.Unmarshal(data, &rule); err != nil {
		return nil, fmt.Errorf("yaml unmarshal: %w", err)
	}
	if strings.TrimSpace(rule.Title) == "" {
		return nil, errors.New("missing rule title")
	}
	if len(rule.Detection) == 0 {
		return nil, errors.New("missing detection section")
	}

	condRaw, ok := rule.Detection["condition"]
	if !ok {
		return nil, errors.New("missing detection.condition")
	}
	condStr, ok := condRaw.(string)
	if !ok || strings.TrimSpace(condStr) == "" {
		return nil, errors.New("detection.condition must be a non-empty string")
	}

	selections := make(map[string]compiledSelection)
	for k, v := range rule.Detection {
		if k == "condition" {
			continue
		}
		sel, err := compileSelection(v)
		if err != nil {
			return nil, fmt.Errorf("compile selection %q: %w", k, err)
		}
		selections[k] = sel
	}

	cond, err := parseCondition(condStr)
	if err != nil {
		return nil, fmt.Errorf("parse condition %q: %w", condStr, err)
	}

	id := strings.TrimSpace(rule.ID)
	if id == "" {
		id = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(rule.Title), " ", "-"))
	}
	level := strings.TrimSpace(rule.Level)
	if level == "" {
		level = "medium"
	}

	return &compiledRule{
		id:         id,
		title:      strings.TrimSpace(rule.Title),
		level:      level,
		tags:       rule.Tags,
		selections: selections,
		condition:  cond,
	}, nil
}

func compileSelection(raw any) (compiledSelection, error) {
	switch v := raw.(type) {
	case map[string]any:
		branch, err := compileBranch(v)
		if err != nil {
			return compiledSelection{}, err
		}
		return compiledSelection{branches: [][]fieldMatcher{branch}}, nil
	case []any:
		// Either a list of maps (OR of branches) or a keyword list (match against any field).
		var branches [][]fieldMatcher
		var keywords []string
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				branch, err := compileBranch(m)
				if err != nil {
					return compiledSelection{}, err
				}
				branches = append(branches, branch)
			} else {
				keywords = append(keywords, fmt.Sprint(item))
			}
		}
		if len(keywords) > 0 {
			branches = append(branches, []fieldMatcher{{
				field:  "",
				mode:   modeContains,
				values: keywords,
			}})
		}
		if len(branches) == 0 {
			return compiledSelection{}, errors.New("empty selection list")
		}
		return compiledSelection{branches: branches}, nil
	default:
		return compiledSelection{}, fmt.Errorf("unsupported selection type %T", raw)
	}
}

func compileBranch(m map[string]any) ([]fieldMatcher, error) {
	if len(m) == 0 {
		return nil, errors.New("empty selection map")
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	matchers := make([]fieldMatcher, 0, len(keys))
	for _, key := range keys {
		fm, err := compileFieldMatcher(key, m[key])
		if err != nil {
			return nil, err
		}
		matchers = append(matchers, fm)
	}
	return matchers, nil
}

func compileFieldMatcher(key string, rawVal any) (fieldMatcher, error) {
	parts := strings.Split(key, "|")
	field := strings.ToLower(strings.TrimSpace(parts[0]))
	fm := fieldMatcher{
		field: field,
		mode:  modeExact,
	}

	useBase64 := false
	for _, mod := range parts[1:] {
		switch strings.ToLower(strings.TrimSpace(mod)) {
		case "contains":
			fm.mode = modeContains
		case "startswith":
			fm.mode = modeStartsWith
		case "endswith":
			fm.mode = modeEndsWith
		case "re":
			fm.mode = modeRegex
		case "all":
			fm.requireAll = true
		case "base64":
			useBase64 = true
		default:
			return fieldMatcher{}, fmt.Errorf("unsupported modifier %q in %q", mod, key)
		}
	}

	vals := valueToStrings(rawVal)
	if len(vals) == 0 {
		return fieldMatcher{}, fmt.Errorf("empty value for field %q", key)
	}

	if useBase64 {
		encoded := make([]string, 0, len(vals))
		for _, v := range vals {
			encoded = append(encoded, base64.StdEncoding.EncodeToString([]byte(v)))
		}
		vals = encoded
		if fm.mode == modeExact {
			fm.mode = modeContains
		}
	}

	if fm.mode == modeRegex {
		fm.regexes = make([]*regexp.Regexp, 0, len(vals))
		for _, pat := range vals {
			re, err := regexp.Compile(pat)
			if err != nil {
				return fieldMatcher{}, fmt.Errorf("invalid regex %q in %q: %w", pat, key, err)
			}
			fm.regexes = append(fm.regexes, re)
		}
	} else {
		fm.values = vals
	}
	return fm, nil
}

func valueToStrings(v any) []string {
	if v == nil {
		return nil
	}
	switch t := v.(type) {
	case string:
		return []string{t}
	case []string:
		return t
	case []int:
		out := make([]string, 0, len(t))
		for _, n := range t {
			out = append(out, fmt.Sprint(n))
		}
		return out
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if item != nil {
				out = append(out, fmt.Sprint(item))
			}
		}
		return out
	default:
		return []string{fmt.Sprint(t)}
	}
}

func isYAMLFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")
}

// --- Condition AST and recursive-descent parser ---

type condNode interface {
	eval(evalSel func(string) bool, selections map[string]compiledSelection) bool
}

type condOr struct{ left, right condNode }

func (n condOr) eval(f func(string) bool, s map[string]compiledSelection) bool {
	return n.left.eval(f, s) || n.right.eval(f, s)
}

type condAnd struct{ left, right condNode }

func (n condAnd) eval(f func(string) bool, s map[string]compiledSelection) bool {
	return n.left.eval(f, s) && n.right.eval(f, s)
}

type condNot struct{ inner condNode }

func (n condNot) eval(f func(string) bool, s map[string]compiledSelection) bool {
	return !n.inner.eval(f, s)
}

type condIdent struct{ name string }

func (n condIdent) eval(f func(string) bool, _ map[string]compiledSelection) bool {
	return f(n.name)
}

type condQuantifier struct {
	all     bool // false => "1 of", true => "all of"
	pattern string
}

func (n condQuantifier) eval(f func(string) bool, selections map[string]compiledSelection) bool {
	matchedCount := 0
	total := 0
	for name := range selections {
		if n.pattern == "them" {
			total++
			if f(name) {
				matchedCount++
				if !n.all {
					return true
				}
			}
			continue
		}
		ok, err := path.Match(n.pattern, name)
		if err == nil && ok {
			total++
			if f(name) {
				matchedCount++
				if !n.all {
					return true
				}
			}
		}
	}
	if total == 0 {
		return false
	}
	if n.all {
		return matchedCount == total
	}
	return matchedCount > 0
}

type condParser struct {
	tokens []string
	pos    int
}

func parseCondition(expr string) (condNode, error) {
	tokens := tokenizeCondition(expr)
	if len(tokens) == 0 {
		return nil, errors.New("empty condition")
	}
	p := &condParser{tokens: tokens}
	node, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.tokens) {
		return nil, fmt.Errorf("unexpected token %q", p.tokens[p.pos])
	}
	return node, nil
}

func tokenizeCondition(expr string) []string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	for _, r := range expr {
		switch r {
		case ' ', '\t', '\r', '\n':
			flush()
		case '(', ')':
			flush()
			tokens = append(tokens, string(r))
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return tokens
}

func (p *condParser) peek() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.pos]
}

func (p *condParser) next() string {
	t := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return t
}

func (p *condParser) parseOr() (condNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = condOr{left: left, right: right}
	}
	return left, nil
}

func (p *condParser) parseAnd() (condNode, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "and") {
		p.next()
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = condAnd{left: left, right: right}
	}
	return left, nil
}

func (p *condParser) parseNot() (condNode, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.next()
		inner, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return condNot{inner: inner}, nil
	}
	return p.parsePrimary()
}

func (p *condParser) parsePrimary() (condNode, error) {
	tok := p.peek()
	if tok == "" {
		return nil, errors.New("unexpected end of condition")
	}
	if tok == "(" {
		p.next()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, errors.New("missing closing ')'")
		}
		return inner, nil
	}
	if (tok == "1" || strings.EqualFold(tok, "all")) && p.pos+2 < len(p.tokens) && strings.EqualFold(p.tokens[p.pos+1], "of") {
		isAll := strings.EqualFold(p.next(), "all")
		p.next() // consume "of"
		pat := p.next()
		return condQuantifier{all: isAll, pattern: pat}, nil
	}
	if tok == ")" || strings.EqualFold(tok, "and") || strings.EqualFold(tok, "or") {
		return nil, fmt.Errorf("unexpected token %q", tok)
	}
	return condIdent{name: p.next()}, nil
}
