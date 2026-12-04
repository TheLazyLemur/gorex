package rexlua

import (
	_ "embed"
	"encoding/json"
)

// ResumeRule is a Program Resume trust rule: a command the server may
// start again by itself after a restart.
type ResumeRule struct {
	Name    string          `json:"name"`
	BuiltIn bool            `json:"built_in"`
	Source  string          `json:"source"`
	Rule    json.RawMessage `json:"rule"`
	KeptEnv []string        `json:"kept_env,omitempty"`
}

// resumeRules are Rex's built-in rules, as its rex config check --json
// reports them with no configuration file.
//
//go:embed resume-rules.json
var resumeRules []byte

// BuiltInResumeRules are the rules in force when the configuration file
// changes none; the configuration's rex.set comes with phase 5's Program
// Resume.
func BuiltInResumeRules() []ResumeRule {
	var out []ResumeRule
	if err := json.Unmarshal(resumeRules, &out); err != nil {
		panic(err)
	}
	return out
}
