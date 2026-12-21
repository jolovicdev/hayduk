package engine

import (
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
	"github.com/jolovicdev/hayduk/internal/protocol"
)

var (
	sessionUserAtRe = regexp.MustCompile(`^\s*(.{1,128}?)\s+@\s+\S`)
	sessionUserUID  = regexp.MustCompile(`^\s*([^\s()]{1,128})\s*\(uid=`)
	sessionDescPeer = regexp.MustCompile(`(?i)->\s*\[?([0-9a-f:.]+)\]?:\d+`)

	sessionProtocolLabels = map[string]bool{
		"ssh": true, "smb": true, "ftp": true, "telnet": true, "mysql": true,
		"postgresql": true, "postgres": true, "mssql": true, "vnc": true,
		"rdp": true, "shell": true, "meterpreter": true,
	}
	sessionNoise = []string{"session ", "opened ", "closed ", "meterpreter ", "command shell"}
)

func sessionUsername(info, desc string) string {
	for _, text := range []string{info, desc} {
		if m := sessionUserAtRe.FindStringSubmatch(text); len(m) == 2 {
			if user := cleanSessionUser(stripSessionProtocol(m[1])); user != "" {
				return user
			}
		}
		if m := sessionUserUID.FindStringSubmatch(text); len(m) == 2 {
			if user := cleanSessionUser(m[1]); user != "" {
				return user
			}
		}
	}
	return ""
}

func stripSessionProtocol(user string) string {
	fields := strings.Fields(strings.TrimSpace(user))
	if len(fields) < 2 || !sessionProtocolLabels[strings.ToLower(strings.TrimSuffix(fields[0], ":"))] {
		return user
	}
	return strings.Join(fields[1:], " ")
}

func cleanSessionUser(user string) string {
	user = strings.TrimSpace(user)
	if user == "" || len(user) > 128 || placeholderSessionUser(user) {
		return ""
	}
	lower := strings.ToLower(user)
	for _, noise := range sessionNoise {
		if strings.Contains(lower, noise) {
			return ""
		}
	}
	return user
}

func placeholderSessionUser(user string) bool {
	switch strings.ToLower(strings.TrimSpace(user)) {
	case "", "unknown", "n/a", "none", "-":
		return true
	}
	return false
}

func daemonSessionUsername(s *msfrpc.Session) string {
	if s == nil {
		return ""
	}
	if user := strings.TrimSpace(s.Username); !placeholderSessionUser(user) {
		return user
	}
	return sessionUsername(s.Info, s.Desc)
}

func sessionTargetHost(s *msfrpc.Session) string {
	if s == nil {
		return ""
	}
	for _, candidate := range []string{s.TargetHost, s.SessionHost} {
		if h := cleanSessionHost(candidate); h != "" {
			return h
		}
	}
	if h := tunnelPeerHost(s.TunnelPeer); h != "" {
		return h
	}
	if m := sessionDescPeer.FindStringSubmatch(s.Desc); len(m) == 2 {
		return cleanSessionHost(m[1])
	}
	return ""
}

func parsePeerToken(token string) string {
	if host, _, err := net.SplitHostPort(token); err == nil {
		if clean := cleanSessionHost(host); clean != "" {
			return clean
		}
	}
	if ip, err := netip.ParseAddr(strings.Trim(token, "[]")); err == nil {
		return ip.String()
	}
	return ""
}

func tunnelPeerHost(peer string) string {
	peer = strings.TrimSpace(peer)
	if peer == "" {
		return ""
	}
	if i := strings.LastIndex(peer, "->"); i >= 0 {
		peer = strings.TrimSpace(peer[i+2:])
	}
	if h := parsePeerToken(peer); h != "" {
		return h
	}
	if strings.Count(peer, "-") == 1 {
		return parsePeerToken(strings.TrimSpace(peer[strings.LastIndex(peer, "-")+1:]))
	}
	return ""
}

func cleanSessionHost(host string) string {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" || len(host) > 253 {
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String()
	}
	if validScanHostname(host) {
		return host
	}
	return ""
}

func enrichSessionState(st *protocol.SessionState, s *msfrpc.Session) bool {
	if st == nil || s == nil {
		return false
	}
	changed := false
	set := func(dst *string, val string) {
		if val = strings.TrimSpace(val); val != "" && *dst != val {
			*dst, changed = val, true
		}
	}
	if user := daemonSessionUsername(s); user != "" {
		set(&st.Username, user)
	}
	if st.TargetHost == "" {
		set(&st.TargetHost, sessionTargetHost(s))
	}
	set(&st.Type, s.Type)
	set(&st.TunnelPeer, s.TunnelPeer)
	set(&st.ViaExploit, s.ViaExploit)
	set(&st.ViaPayload, s.ViaPayload)
	set(&st.Info, s.Info)
	set(&st.SessionHost, cleanSessionHost(s.SessionHost))
	set(&st.UUID, s.UUID)
	return changed
}
