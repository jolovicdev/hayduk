package engine

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

const attackMatchCap = 200

var (
	serviceAliases = map[string]string{
		"microsoft-ds": "smb", "netbios-ssn": "smb", "ms-wbt-server": "rdp",
		"ms-sql-s": "mssql", "ms-sql-m": "mssql", "http-proxy": "http", "https-alt": "http",
		"domain": "dns", "postgresql": "postgres", "imaps": "imap", "pop3s": "pop3",
	}
	portServices = map[int]string{
		21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 88: "kerberos",
		110: "pop3", 139: "netbios", 143: "imap", 161: "snmp", 389: "ldap", 443: "http", 445: "smb",
		591: "http", 993: "imap", 995: "pop3", 1433: "mssql", 2049: "nfs", 3306: "mysql",
		3389: "rdp", 5432: "postgres", 5900: "vnc", 6379: "redis", 8000: "http", 8080: "http",
		8443: "http", 27017: "mongodb",
	}
	junkServices  = map[string]bool{"unknown": true, "tcpwrapped": true, "service": true, "tcp": true, "udp": true, "ssl": true, "tls": true, "ip": true}
	nonRemoteCats = map[string]bool{"local": true, "fileformat": true, "dos": true, "browser": true, "capture": true, "evasion": true}
	osPlatforms   = map[string]bool{
		"windows": true, "linux": true, "unix": true, "netware": true, "solaris": true,
		"aix": true, "android": true, "apple_ios": true, "osx": true, "macos": true,
		"bsd": true, "bsdi": true, "freebsd": true, "openbsd": true, "irix": true,
		"hpux": true, "novell": true, "mainframe": true,
	}
	osPrefixes = []struct{ sub, prefix string }{
		{"windows", "windows"}, {"mac os", "osx"}, {"macos", "osx"}, {"darwin", "osx"},
		{"osx", "osx"}, {"os x", "osx"}, {"android", "android"}, {"freebsd", "freebsd"},
		{"openbsd", "openbsd"}, {"solaris", "solaris"}, {"sunos", "solaris"},
		{"linux", "linux"}, {"unix", "unix"},
	}
	rankWeights = map[string]int{"excellent": 7, "great": 6, "good": 5, "normal": 4, "average": 2, "low": 1, "manual": 0}
)

func serviceToken(name string, port int) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return portServices[port]
	}
	name = strings.TrimPrefix(strings.TrimPrefix(name, "ssl/"), "tls/")
	if name == "" || junkServices[name] {
		return ""
	}
	if alias, ok := serviceAliases[name]; ok {
		return alias
	}
	for _, tok := range []string{"http", "smb"} {
		if strings.Contains(name, tok) {
			return tok
		}
	}
	return name
}

func osPathPrefix(osName string) string {
	osName = strings.ToLower(osName)
	for _, p := range osPrefixes {
		if strings.Contains(osName, p.sub) {
			return p.prefix
		}
	}
	return ""
}

func platformAllowed(plat, prefix string) bool {
	return prefix == "" || plat == "" || plat == prefix ||
		(prefix == "osx" && plat == "macos") ||
		(plat == "unix" && prefix == "linux") ||
		(plat == "linux" && prefix == "unix")
}

type tokHit struct {
	port  int
	named bool
}

type attackIndex struct {
	entries      []attackEntry
	bySeg, byTok map[string][]int
}

type attackEntry struct {
	name, plat, rkey string
	segs             []string
	idx              *attackIndex
}

func appendUniqueIdx(m map[string][]int, key string, i int) {
	if list := m[key]; len(list) == 0 || list[len(list)-1] != i {
		m[key] = append(list, i)
	}
}

func prepareAttacks(exploits []string) []attackEntry {
	entries := make([]attackEntry, 0, len(exploits))
	bySeg := make(map[string][]int, len(exploits))
	byTok := make(map[string][]int, len(exploits))
	for _, name := range exploits {
		segs := strings.Split(strings.ToLower(name), "/")
		if slices.ContainsFunc(segs, func(s string) bool { return nonRemoteCats[s] }) {
			continue
		}
		plat := ""
		if len(segs) > 0 && osPlatforms[segs[0]] {
			plat = segs[0]
		}
		ei := len(entries)
		entries = append(entries, attackEntry{name: name, plat: plat, rkey: rankKey(msfrpc.ExploitModuleType, name), segs: segs})
		for _, seg := range segs {
			appendUniqueIdx(bySeg, seg, ei)
			if strings.ContainsRune(seg, '_') {
				for part := range strings.SplitSeq(seg, "_") {
					if part != "" && part != seg {
						appendUniqueIdx(byTok, part, ei)
					}
				}
			}
		}
	}
	if len(entries) == 0 {
		return nil
	}
	entries[0].idx = &attackIndex{entries: entries, bySeg: bySeg, byTok: byTok}
	return entries
}

func exploitRankWeight(rank string) int {
	if w, ok := rankWeights[strings.ToLower(strings.TrimSpace(rank))]; ok {
		return w
	}
	return 3
}

func lookupExploitRank(ranks map[string]string, name, rkey string) string {
	if len(ranks) == 0 {
		return ""
	}
	if r, ok := ranks[rkey]; ok {
		return r
	}
	return ranks[name]
}

func matchAttacks(exploits []string, services []*protocol.ServiceState, osName string) []protocol.AttackMatch {
	return matchPreparedAttacks(prepareAttacks(exploits), services, osName, nil)
}

func matchPreparedAttacks(entries []attackEntry, services []*protocol.ServiceState, osName string, ranks map[string]string) []protocol.AttackMatch {
	tokenPorts := make(map[string]tokHit)
	for _, s := range services {
		if s == nil || (s.State != "" && s.State != "open") {
			continue
		}
		t := serviceToken(s.Name, s.Port)
		if t == "" {
			continue
		}
		named := strings.TrimSpace(s.Name) != ""
		if prev, ok := tokenPorts[t]; !ok || (named && !prev.named) || (named == prev.named && s.Port > 0 && (prev.port == 0 || s.Port < prev.port)) {
			tokenPorts[t] = tokHit{port: s.Port, named: named}
		}
	}
	if len(tokenPorts) == 0 || len(entries) == 0 {
		return []protocol.AttackMatch{}
	}
	idx := entries[0].idx
	if idx == nil {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.name
		}
		rebuilt := prepareAttacks(names)
		if len(rebuilt) == 0 {
			return []protocol.AttackMatch{}
		}
		idx = rebuilt[0].idx
	}
	prefix := osPathPrefix(osName)
	tokens := slices.Sorted(maps.Keys(tokenPorts))
	hits := make(map[int]string)
	var segPos map[int]int
	for _, tok := range tokens {
		for _, ei := range idx.bySeg[tok] {
			e := idx.entries[ei]
			if !platformAllowed(e.plat, prefix) {
				continue
			}
			prevTok, dup := hits[ei]
			if !dup {
				hits[ei] = tok
				continue
			}
			if segPos == nil {
				segPos = make(map[int]int)
			}
			prevPos, ok := segPos[ei]
			if !ok {
				prevPos = slices.Index(e.segs, prevTok)
			}
			if pos := slices.Index(e.segs, tok); pos < prevPos {
				segPos[ei], hits[ei] = pos, tok
			} else if !ok {
				segPos[ei] = prevPos
			}
		}
	}
	for _, tok := range tokens {
		for _, ei := range idx.byTok[tok] {
			if _, ok := hits[ei]; !ok && platformAllowed(idx.entries[ei].plat, prefix) {
				hits[ei] = tok
			}
		}
		if strings.ContainsRune(tok, '_') {
			for ei, e := range idx.entries {
				if _, ok := hits[ei]; !ok && platformAllowed(e.plat, prefix) && slices.ContainsFunc(e.segs, func(s string) bool { return hasDelimitedToken(s, tok) }) {
					hits[ei] = tok
				}
			}
		}
	}

	reasons := make(map[string][2]string, len(tokens))
	for _, tok := range tokens {
		base := "service " + tok
		osReason := base
		if prefix != "" {
			osReason += " · " + prefix
		}
		reasons[tok] = [2]string{base, osReason}
	}
	type ranked struct {
		match      protocol.AttackMatch
		osFirst    bool
		rankWeight int
	}
	found := make([]ranked, 0, len(hits))
	for ei, tok := range hits {
		e := idx.entries[ei]
		osFirst := prefix != "" && len(e.segs) > 1 && e.segs[0] == prefix
		ri := 0
		if osFirst {
			ri = 1
		}
		rank := lookupExploitRank(ranks, e.name, e.rkey)
		found = append(found, ranked{
			match:      protocol.AttackMatch{Name: e.name, Reason: reasons[tok][ri], Port: tokenPorts[tok].port, Rank: rank},
			osFirst:    osFirst,
			rankWeight: exploitRankWeight(rank),
		})
	}
	slices.SortFunc(found, func(a, b ranked) int {
		if a.osFirst != b.osFirst {
			if a.osFirst {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.rankWeight, a.rankWeight), cmp.Compare(a.match.Name, b.match.Name))
	})
	matches := make([]protocol.AttackMatch, min(len(found), attackMatchCap))
	for i := range matches {
		matches[i] = found[i].match
	}
	return matches
}

func hasDelimitedToken(seg, tok string) bool {
	if tok == "" {
		return false
	}
	for start := 0; start <= len(seg)-len(tok); {
		idx := strings.Index(seg[start:], tok)
		if idx < 0 {
			return false
		}
		pos, end := start+idx, start+idx+len(tok)
		if (pos == 0 || seg[pos-1] == '_') && (end == len(seg) || seg[end] == '_') {
			return true
		}
		start = pos + 1
	}
	return false
}

// snapshotForAttacks copies immutable host/service pointers under e.mu so matching runs unlocked.
func (e *Engine) snapshotForAttacks(hostSet map[string]bool) ([]attackEntry, []string, map[string]string, []*protocol.HostState, []*protocol.ServiceState) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var exploits []string
	if len(e.preparedAttacks) == 0 && e.modules != nil {
		exploits = slices.Clone(e.modules.Exploits)
	}
	var hosts []*protocol.HostState
	for _, h := range e.hosts {
		if h != nil && hostSet[h.Address] {
			hosts = append(hosts, h)
		}
	}
	var svcs []*protocol.ServiceState
	if len(hosts) > 0 {
		for _, s := range e.services {
			if s != nil && hostSet[s.Host] {
				svcs = append(svcs, s)
			}
		}
	}
	return e.preparedAttacks, exploits, maps.Clone(e.moduleRanks), hosts, svcs
}

func (e *Engine) attacksFind(host string) (json.RawMessage, *protocol.ErrorBody) {
	catalogue, exploits, ranks, hosts, svcs := e.snapshotForAttacks(map[string]bool{host: true})
	if len(hosts) == 0 {
		return nil, badParam("no such host: " + host)
	}
	if len(catalogue) == 0 && len(exploits) > 0 {
		catalogue = prepareAttacks(exploits)
	}
	return mustJSON(protocol.AttacksPayload{Host: host, Matches: matchPreparedAttacks(catalogue, svcs, hosts[0].OSName, ranks)}), nil
}
