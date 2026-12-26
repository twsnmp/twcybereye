package sigma

// Rule represents a parsed Sigma YAML rule.
type Rule struct {
	ID          string         `yaml:"id"`
	Title       string         `yaml:"title"`
	Status      string         `yaml:"status"`
	Description string         `yaml:"description"`
	Level       string         `yaml:"level"`
	Tags        []string       `yaml:"tags"`
	LogSource   LogSource      `yaml:"logsource"`
	Detection   map[string]any `yaml:"detection"`
}

// LogSource describes the target log source for a Sigma rule.
type LogSource struct {
	Category string `yaml:"category"`
	Product  string `yaml:"product"`
	Service  string `yaml:"service"`
}

// Match represents a single Sigma rule match against an event.
type Match struct {
	RuleID string
	Title  string
	Level  string
	Tags   []string
}
