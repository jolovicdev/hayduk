package main

import (
	"bufio"
	"cmp"
	"fmt"
	"os"
	"runtime"
	"slices"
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
	name, token, source string
}

// loadOperatorTokens resolves bound per-operator tokens from a 0600 file and
// environment variables (never CLI flags). Errors never echo token values.
func loadOperatorTokens(flagFile string, environ []string, team bool) (map[string]string, []string, error) {
	var envFile, envBulk string
	var envIndiv []operatorSpec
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
			name := strings.TrimPrefix(k, envOperatorPrefix)
			envIndiv = append(envIndiv, operatorSpec{
				name:   strings.TrimSpace(name),
				token:  strings.TrimSpace(v),
				source: k,
			})
		}
	}
	slices.SortFunc(envIndiv, func(a, b operatorSpec) int { return cmp.Compare(a.name, b.name) })

	filePath := strings.TrimSpace(flagFile)
	if filePath == "" {
		filePath = strings.TrimSpace(envFile)
	}
	if filePath == "" && strings.TrimSpace(envBulk) == "" && len(envIndiv) == 0 {
		return nil, nil, nil
	}
	if !team {
		return nil, nil, fmt.Errorf("operator tokens require --team: per-operator tokens exist to share one campaign")
	}

	var specs []operatorSpec
	if filePath != "" {
		fs, err := readOperatorsFile(filePath)
		if err != nil {
			return nil, nil, err
		}
		specs = append(specs, fs...)
	}
	if strings.TrimSpace(envBulk) != "" {
		bs, err := parseOperatorsEnv(envBulk)
		if err != nil {
			return nil, nil, err
		}
		specs = append(specs, bs...)
	}
	return validateOperatorSpecs(append(specs, envIndiv...))
}

func splitOperatorSpec(raw, source, errMsg string) (operatorSpec, error) {
	name, tok, ok := strings.Cut(raw, "=")
	if !ok {
		return operatorSpec{}, fmt.Errorf("%s", errMsg)
	}
	return operatorSpec{name: strings.TrimSpace(name), token: strings.TrimSpace(tok), source: source}, nil
}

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
	for lineNo := 1; sc.Scan(); lineNo++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		src := fmt.Sprintf("%s:%d", path, lineNo)
		spec, err := splitOperatorSpec(line, src, fmt.Sprintf("operators file %s: expected name=token", src))
		if err != nil {
			return nil, err
		}
		specs = append(specs, spec)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("operators file %s: %w", path, err)
	}
	if len(specs) == 0 {
		return nil, fmt.Errorf("operators file %s defines no operators", path)
	}
	return specs, nil
}

func parseOperatorsEnv(raw string) ([]operatorSpec, error) {
	var specs []operatorSpec
	for _, line := range strings.Split(raw, "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, item := range strings.Split(line, ",") {
			if item = strings.TrimSpace(item); item == "" {
				continue
			}
			spec, err := splitOperatorSpec(item, envOperators, envOperators+": expected name=token entries")
			if err != nil {
				return nil, err
			}
			specs = append(specs, spec)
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

func validOperatorToken(tok string) bool {
	if len(tok) < minOperatorTokLen {
		return false
	}
	for i := range len(tok) {
		if b := tok[i]; b < 0x21 || b > 0x7e || strings.IndexByte(`";\,+&#%?`, b) >= 0 {
			return false
		}
	}
	return true
}

func validateOperatorSpecs(specs []operatorSpec) (map[string]string, []string, error) {
	operators := make(map[string]string, len(specs))
	names := make(map[string]bool, len(specs))
	ordered := make([]string, 0, len(specs))
	for _, sp := range specs {
		if !validOperatorName(sp.name) {
			return nil, nil, fmt.Errorf("%s: operator name %q must be 1-%d printable characters", sp.source, sp.name, maxOperatorNameLen)
		}
		if len(sp.token) < minOperatorTokLen {
			return nil, nil, fmt.Errorf("operator %q (%s) has a token shorter than %d characters", sp.name, sp.source, minOperatorTokLen)
		}
		if !validOperatorToken(sp.token) {
			return nil, nil, fmt.Errorf("operator %q (%s) has a token containing unsupported characters (use printable ASCII without quotes, semicolons, backslashes, commas, or URL delimiters)", sp.name, sp.source)
		}
		if names[sp.name] {
			return nil, nil, fmt.Errorf("operator %q is defined more than once", sp.name)
		}
		if _, exists := operators[sp.token]; exists {
			return nil, nil, fmt.Errorf("operator %q reuses another operator's token", sp.name)
		}
		operators[sp.token] = sp.name
		names[sp.name] = true
		ordered = append(ordered, sp.name)
	}
	return operators, ordered, nil
}
