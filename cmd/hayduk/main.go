package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/jolovicdev/hayduk/internal/engine"
	"github.com/jolovicdev/hayduk/internal/server"
	"github.com/jolovicdev/hayduk/internal/store"
)

const (
	errTeamWildcard = "--team needs a specific interface address, not a wildcard bind; find one with `ip addr`, e.g. --listen 192.168.1.10:8787"
	errTeamLoopback = "--team needs a non-loopback --listen bind; operators connect from other machines"
)

var version = "1.1.0"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "hayduk:", err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:0", "host:port to bind")
	team := flag.Bool("team", false, "shared campaign for several operators on a trusted network")
	dev := flag.Bool("dev", false, "proxy UI to a vite dev server")
	devUpstream := flag.String("dev-upstream", "http://127.0.0.1:5173", "vite dev server URL")
	noBrowser := flag.Bool("no-browser", false, "do not open a browser")
	noPersist := flag.Bool("no-persist", false, "do not write the campaign audit log or saved state to disk")
	dataDir := flag.String("data-dir", defaultDataDir(), "directory for the campaign audit log and saved state")
	tlsCert := flag.String("tls-cert", "", "TLS certificate file (PEM); serves the UI over HTTPS")
	tlsKey := flag.String("tls-key", "", "TLS private key file (PEM)")
	operatorsFile := flag.String("operators-file", "", "path to a 0600 file with name=token lines binding operator identities (team mode; or set HAYDUK_OPERATORS_FILE / HAYDUK_OPERATORS / HAYDUK_OPERATOR_<name>)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("hayduk", version)
		return nil
	}
	listenSet := false
	flag.Visit(func(f *flag.Flag) { listenSet = listenSet || f.Name == "listen" })
	if *team {
		if !listenSet {
			return fmt.Errorf("--team needs an explicit --listen bind, e.g. --listen 192.168.1.10:8787")
		}
		if err := validateTeamListen(*listen); err != nil {
			return err
		}
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return fmt.Errorf("--tls-cert and --tls-key must be given together")
	}

	operators, operatorNames, err := loadOperatorTokens(*operatorsFile, os.Environ(), *team)
	if err != nil {
		return err
	}
	var token string
	if !(*team && len(operators) > 0) {
		if token, err = generateToken(operators); err != nil {
			return err
		}
	}

	var st *store.Store
	if !*noPersist && *dataDir != "" {
		if opened, err := store.Open(*dataDir); err != nil {
			fmt.Fprintln(os.Stderr, "hayduk: state disabled:", err)
		} else {
			st = opened
			defer st.Close() // runs after eng.Shutdown (LIFO)
		}
	}
	eng := engine.New(engine.Config{Store: st})
	defer eng.Shutdown()

	opts := server.Options{Version: version, Team: *team, Operators: operators}
	if *dev {
		opts.DevUpstream = *devUpstream
	}
	srv := server.New(eng, token, opts)

	var url string
	if *tlsCert != "" {
		url, err = srv.ListenTLS(*listen, *tlsCert, *tlsKey)
	} else {
		url, err = srv.Listen(*listen)
	}
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer srv.Close()

	if *team {
		if tcpAddr, ok := srv.Addr().(*net.TCPAddr); ok {
			if err := validateTeamIP(tcpAddr.IP); err != nil {
				return err
			}
		}
	}

	fmt.Println("hayduk", version, "-", url)
	if token != "" {
		fmt.Println(url + "/?token=" + token)
	}
	if len(operatorNames) > 0 {
		fmt.Printf("operators loaded (%d): %s (open %s/?token=<operator-token>)\n",
			len(operatorNames), strings.Join(operatorNames, ", "), url)
	}
	if st != nil {
		fmt.Println("state directory:", st.Dir())
	}
	if *team {
		if len(operators) > 0 {
			fmt.Println("team mode: operators authenticate with their bound tokens; no shared anonymous token is enabled")
		} else {
			fmt.Println("team mode: share that link with operators on a trusted network; it carries the auth token")
		}
	}
	if !*noBrowser && !*team && token != "" {
		openBrowser(url + "/?token=" + token)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	return nil
}

func generateToken(avoid map[string]string) (string, error) {
	buf := make([]byte, 16)
	for {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("cannot generate token: %w", err)
		}
		tok := hex.EncodeToString(buf)
		if _, exists := avoid[tok]; !exists {
			return tok, nil
		}
	}
}

func validateTeamListen(addr string) error {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		if wildcardHost(host) {
			return fmt.Errorf("%s", errTeamWildcard)
		}
		if loopbackOnly(host) {
			return fmt.Errorf("%s", errTeamLoopback)
		}
	}
	if resolved, err := net.ResolveTCPAddr("tcp", addr); err == nil {
		return validateTeamIP(resolved.IP)
	}
	return nil
}

func validateTeamIP(ip net.IP) error {
	parsed, ok := netip.AddrFromSlice(ip)
	if !ok || parsed.Unmap().IsUnspecified() {
		return fmt.Errorf("%s", errTeamWildcard)
	}
	if parsed.Unmap().IsLoopback() {
		return fmt.Errorf("%s", errTeamLoopback)
	}
	return nil
}

func wildcardHost(host string) bool {
	if host == "" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().IsUnspecified()
	}
	n, err := strconv.ParseUint(host, 0, 32)
	return err == nil && n == 0
}

func loopbackOnly(host string) bool {
	if host == "" {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().IsLoopback()
	}
	addrs, err := net.LookupHost(host)
	if err != nil || len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if ip, err := netip.ParseAddr(a); err != nil || !ip.Unmap().IsLoopback() {
			return false
		}
	}
	return true
}

func defaultDataDir() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, "hayduk")
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}
