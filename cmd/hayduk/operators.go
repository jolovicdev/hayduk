package main

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"unicode"
)

const (
	envOperatorsFile   = "HAYDUK_OPERATORS_FILE"
	envOperators       = "HAYDUK_OPERATORS"
	envOperatorPrefix  = "HAYDUK_OPERATOR_"
	minOperatorTokLen  = 16
	maxOperatorNameLen = 32
)

type operatorSpec struct {
	name   string
	token  string
	source string
}

// loadOperatorTokens resolves bound per-operator tokens from a 0600 config
// file (--operators-file or HAYDUK_OPERATORS_FILE) and environment variables
// (HAYDUK_OPERATORS and HAYDUK_OPERATOR_<name>). Tokens are never accepted as
// CLI flags so secrets cannot leak into shell history or process listings.
//
// Returns a token->name lookup map and the loaded operator names in
// deterministic order. Error messages never echo token values.
func loadOperatorTokens(flagFile string, environ []string, team bool) (map[string]string, []string, error) {
	var envFile, envBulk string
	type envKV struct {
		name string
		val  string
	}
	var envIndividual []envKV

	for _, entry := range environ {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		switch {
		case k == envOperatorsFile:
			envFile = v
		case k == envOperators:
			envBulk = v
		case strings.HasPrefix(k, envOperatorPrefix):
			envIndividual = append(envIndividual, envKV{
				name: strings.TrimPrefix(k, envOperatorPrefix),
				val:  v,
			})
		}
	}
	sort.Slice(envIndividual, func(i, j int) bool {
		return envIndividual[i].name < envIndividual[j].name
	})

	filePath := strings.TrimSpace(flagFile)
	if filePath == "" {
		filePath = strings.TrimSpace(envFile)
	}

	hasSource := filePath != "" || strings.TrimSpace(envBulk) != "" || len(envIndividual) > 0
	if !hasSource {
		return nil, nil, nil
	}
	if !team {
		return nil, nil, fmt.Errorf("operator tokens require --team: per-operator tokens exist to share one campaign")
	}

	var specs []operatorSpec
	if filePath != "" {
		fileSpecs, err := readOperatorsFile(filePath)
		if err != nil {
			return nil, nil, err
		}
		specs = append(specs, fileSpecs...)
	}
	if strings.TrimSpace(envBulk) != "" {
		bulkSpecs, err := parseOperatorsEnv(envBulk)
		if err != nil {
			return nil, nil, err
		}
		specs = append(specs, bulkSpecs...)
	}
	for _, kv := range envIndividual {
		specs = append(specs, operatorSpec{
			name:   strings.TrimSpace(kv.name),
			token:  strings.TrimSpace(kv.val),
			source: envOperatorPrefix + kv.name,
		})
	}

	return validateOperatorSpecs(specs)
}

// readOperatorsFile opens path, verifies it is a regular file private to the
// current user (0600 / no group or world bits on Unix), and parses name=token
// lines. Blank lines and full-line # comments are ignored.
func readOperatorsFile(path string) ([]operatorSpec, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("operators file: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("operators file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("operators file %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" {
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("operators file %s is accessible to other users; chmod 600 it", path)
		}
		if uid := os.Getuid(); uid >= 0 && info.Sys() != nil {
			if owner := fileOwnerUID(info); owner >= 0 && owner != uid {
				return nil, fmt.Errorf("operators file %s is owned by another user", path)
			}
		}
	}

	var specs []operatorSpec
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, tok, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("operators file %s:%d: expected name=token", path, lineNo)
		}
		specs = append(specs, operatorSpec{
			name:   strings.TrimSpace(name),
			token:  strings.TrimSpace(tok),
			source: fmt.Sprintf("%s:%d", path, lineNo),
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("operators file %s: %w", path, err)
	}
	if len(specs) == 0 {
		return nil, fmt.Errorf("operators file %s defines no operators", path)
	}
	return specs, nil
}

// parseOperatorsEnv splits HAYDUK_OPERATORS on newlines and commas into
// name=token bindings. Full-line # comments are ignored when multiline.
func parseOperatorsEnv(raw string) ([]operatorSpec, error) {
	var specs []operatorSpec
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, item := range strings.Split(line, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			name, tok, ok := strings.Cut(item, "=")
			if !ok {
				return nil, fmt.Errorf("%s: expected name=token entries", envOperators)
			}
			specs = append(specs, operatorSpec{
				name:   strings.TrimSpace(name),
				token:  strings.TrimSpace(tok),
				source: envOperators,
			})
		}
	}
	if len(specs) == 0 {
		return nil, fmt.Errorf("%s defines no operators", envOperators)
	}
	return specs, nil
}

func validOperatorName(name string) bool {
	if name == "" || len([]rune(name)) > maxOperatorNameLen {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func validOperatorToken(token string) bool {
	if len(token) < minOperatorTokLen {
		return false
	}
	for _, r := range token {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validateOperatorSpecs(specs []operatorSpec) (map[string]string, []string, error) {
	operators := make(map[string]string, len(specs))
	names := make(map[string]bool, len(specs))
	orderedNames := make([]string, 0, len(specs))
	for _, spec := range specs {
		if !validOperatorName(spec.name) {
			return nil, nil, fmt.Errorf("%s: operator name %q must be 1-%d printable characters", spec.source, spec.name, maxOperatorNameLen)
		}
		if len(spec.token) < minOperatorTokLen {
			return nil, nil, fmt.Errorf("operator %q (%s) has a token shorter than %d characters", spec.name, spec.source, minOperatorTokLen)
		}
		if !validOperatorToken(spec.token) {
			return nil, nil, fmt.Errorf("operator %q (%s) has a token containing whitespace or control characters", spec.name, spec.source)
		}
		if names[spec.name] {
			return nil, nil, fmt.Errorf("operator %q is defined more than once", spec.name)
		}
		if _, exists := operators[spec.token]; exists {
			return nil, nil, fmt.Errorf("operator %q reuses another operator's token", spec.name)
		}
		operators[spec.token] = spec.name
		names[spec.name] = true
		orderedNames = append(orderedNames, spec.name)
	}
	return operators, orderedNames, nil
}
