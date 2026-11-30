package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	ldap "github.com/go-ldap/ldap/v3"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type config struct {
	host, port, user, password, base, mode, listen string
	usersFile                                      string
	batchSize                                      int
	assumeUnlockedIfMissing                        bool
	interval, timeout                              time.Duration
	tls                                            *tls.Config
}

func pollLogLevel(status string) slog.Level {
	switch status {
	case "error":
		return slog.LevelError
	case "partial":
		return slog.LevelWarn
	default:
		return slog.LevelInfo
	}
}

func fatalEvent(event string, args ...any) {
	slog.Error(event, append([]any{"event", event, "status", "error"}, args...)...)
	os.Exit(1)
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func duration(k, d string) time.Duration {
	v, e := time.ParseDuration(env(k, d))
	if e != nil || v <= 0 {
		fatalEvent("config_load", "reason", "invalid_duration", "variable", k)
	}
	return v
}
func load() config {
	c := config{host: os.Getenv("LDAP_HOST"), user: os.Getenv("LDAP_BIND_USER"), password: os.Getenv("LDAP_BIND_PASSWORD"), base: os.Getenv("LDAP_BASE_DN"), mode: env("LDAP_TLS_MODE", "ldaps"), listen: env("LISTEN_ADDRESS", ":8080"), interval: duration("LDAP_POLL_INTERVAL", "60s"), timeout: duration("LDAP_TIMEOUT", "10s")}
	p := "389"
	if c.mode == "ldaps" {
		p = "636"
	}
	c.port = env("LDAP_PORT", p)
	if c.mode != "ldaps" && c.mode != "starttls" && c.mode != "plain" {
		fatalEvent("config_load", "reason", "invalid_tls_mode")
	}
	c.usersFile = env("LDAP_USERS_FILE", "/config/accounts.txt")
	var err error
	c.assumeUnlockedIfMissing, err = strconv.ParseBool(env("LDAP_ASSUME_UNLOCKED_IF_MISSING", "false"))
	if err != nil {
		fatalEvent("config_load", "reason", "invalid_assume_unlocked")
	}
	if c.assumeUnlockedIfMissing {
		slog.Warn("Missing nsAccountLock treated as unlocked; verify LDAP ACL", "event", "config_warning", "reason", "assume_unlocked_if_missing")
	}
	c.batchSize, err = strconv.Atoi(env("LDAP_BATCH_SIZE", "100"))
	if err != nil || c.batchSize < 1 || c.batchSize > 1000 {
		fatalEvent("config_load", "reason", "invalid_batch_size")
	}
	if c.host == "" || c.user == "" || c.password == "" {
		fatalEvent("config_load", "reason", "required_ldap_settings_missing")
	}
	c.tls = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: env("LDAP_TLS_SERVER_NAME", c.host)}
	if path := os.Getenv("LDAP_CA_FILE"); path != "" {
		pem, e := os.ReadFile(path)
		if e != nil {
			fatalEvent("ca_load", "reason", "read_failed")
		}
		roots, e := x509.SystemCertPool()
		if e != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			fatalEvent("ca_load", "reason", "invalid_pem")
		}
		c.tls.RootCAs = roots
		slog.Info("ca_load", "event", "ca_load", "status", "success")
	}
	if c.mode == "plain" {
		slog.Warn("LDAP bind credentials will be sent without TLS", "event", "config_warning", "reason", "plain_ldap")
	}
	return c
}
func connect(c config) (*ldap.Conn, string, error) {
	scheme := "ldap"
	if c.mode == "ldaps" {
		scheme = "ldaps"
	}
	started := time.Now()
	l, e := ldap.DialURL(scheme+"://"+net.JoinHostPort(c.host, c.port), ldap.DialWithDialer(&net.Dialer{Timeout: c.timeout}), ldap.DialWithTLSConfig(c.tls))
	if e != nil {
		slog.Error("ldap_connect", "event", "ldap_connect", "status", "error", "duration_seconds", time.Since(started).Seconds())
		return nil, "", e
	}
	l.SetTimeout(c.timeout)
	if c.mode == "starttls" {
		if e = l.StartTLS(c.tls); e != nil {
			slog.Error("ldap_starttls", "event", "ldap_starttls", "status", "error", "duration_seconds", time.Since(started).Seconds())
			l.Close()
			return nil, "", e
		}
	}
	slog.Info("ldap_connect", "event", "ldap_connect", "status", "success", "duration_seconds", time.Since(started).Seconds())
	if !strings.Contains(c.user, "=") {
		base, err := discoverBase(l, c.base)
		if err != nil {
			slog.Error("ldap_base_discovery", "event", "ldap_base_discovery", "status", "error")
			l.Close()
			return nil, "", err
		}
		c.user = "uid=" + ldap.EscapeDN(c.user) + ",cn=users,cn=accounts," + base
	}
	started = time.Now()
	if e = l.Bind(c.user, c.password); e != nil {
		slog.Error("ldap_bind", "event", "ldap_bind", "status", "error", "duration_seconds", time.Since(started).Seconds())
		l.Close()
		return nil, "", e
	}
	slog.Info("ldap_bind", "event", "ldap_bind", "status", "success", "duration_seconds", time.Since(started).Seconds())
	return l, c.user, nil
}
func search(l *ldap.Conn, base string, scope int, filter string, attrs []string) (*ldap.SearchResult, error) {
	return l.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 2, 0, false, filter, attrs, nil))
}
func flag(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
func discoverBase(l *ldap.Conn, configured string) (string, error) {
	if configured != "" {
		return configured, nil
	}
	r, err := search(l, "", ldap.ScopeBaseObject, "(objectClass=*)", []string{"namingContexts", "defaultNamingContext"})
	if err != nil {
		return "", err
	}
	if len(r.Entries) != 1 {
		return "", fmt.Errorf("RootDSE unavailable; set LDAP_BASE_DN")
	}
	e := r.Entries[0]
	if v := e.GetEqualFoldAttributeValue("defaultNamingContext"); v != "" {
		return v, nil
	}
	var bases []string
	for _, v := range e.GetEqualFoldAttributeValues("namingContexts") {
		if strings.HasPrefix(strings.ToLower(v), "dc=") {
			bases = append(bases, v)
		}
	}
	if len(bases) != 1 {
		return "", fmt.Errorf("ambiguous namingContexts; set LDAP_BASE_DN")
	}
	return bases[0], nil
}
func expiry(m map[string]float64, prefix, value string, now time.Time) {
	m[prefix+"expiry_known"] = 0
	if value == "" {
		return
	}
	t, err := time.Parse("20060102150405Z0700", value)
	if err != nil {
		return
	}
	m[prefix+"expiry_known"] = 1
	m[prefix+"expiry_timestamp_seconds"] = float64(t.Unix())
	m[prefix+"days_remaining"] = t.Sub(now).Hours() / 24
	m[prefix+"expired"] = flag(!t.After(now))
}
func readUsers(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseUsers(bufio.NewScanner(f))
}
func parseUsers(sc *bufio.Scanner) ([]string, error) {
	users := []string{}
	seen := map[string]bool{}
	for sc.Scan() {
		u := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if u == "" || strings.HasPrefix(u, "#") {
			continue
		}
		k := strings.ToLower(u)
		if strings.ContainsAny(u, " \t\x00") {
			return nil, fmt.Errorf("invalid account line")
		}
		if !seen[k] {
			users = append(users, u)
			seen[k] = true
		}
	}
	return users, sc.Err()
}
func age(m map[string]float64, name, value string, now time.Time) {
	t, err := time.Parse("20060102150405Z0700", value)
	if err != nil {
		return
	}
	m[name+"_timestamp_seconds"] = float64(t.Unix())
	if name == "password_last_change" {
		m["password_age_days"] = now.Sub(t).Hours() / 24
	}
	if name == "created" {
		m["age_days"] = now.Sub(t).Hours() / 24
	}
}

type account struct {
	metrics map[string]float64
	emails  []string
}

func accountMetrics(a *ldap.Entry, now time.Time, assumeUnlockedIfMissing bool) account {
	m := map[string]float64{"exists": 1, "lock_known": 0, "temporary_lock_known": 0}
	lockValues := a.GetEqualFoldAttributeValues("nsAccountLock")
	lockValue := ""
	if len(lockValues) == 1 {
		lockValue = strings.ToLower(strings.TrimSpace(lockValues[0]))
	} else if len(lockValues) == 0 && assumeUnlockedIfMissing {
		lockValue = "false"
	}
	switch lockValue {
	case "true":
		m["lock_known"] = 1
		m["locked"] = 1
		m["disabled"] = 1
	case "false":
		m["lock_known"] = 1
		m["locked"] = 0
		m["disabled"] = 0
	}
	expiry(m, "password_", a.GetEqualFoldAttributeValue("krbPasswordExpiration"), now)
	expiry(m, "", a.GetEqualFoldAttributeValue("krbPrincipalExpiration"), now)
	age(m, "password_last_change", a.GetEqualFoldAttributeValue("krbLastPwdChange"), now)
	age(m, "created", a.GetEqualFoldAttributeValue("createTimestamp"), now)
	age(m, "modified", a.GetEqualFoldAttributeValue("modifyTimestamp"), now)
	emails := []string{}
	seen := map[string]bool{}
	for _, v := range a.GetEqualFoldAttributeValues("mail") {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] {
			emails = append(emails, v)
			seen[v] = true
		}
	}
	if len(emails) == 0 {
		emails = append(emails, "")
	}
	sort.Strings(emails)
	return account{m, emails}
}

var attrs = []string{"uid", "mail", "nsAccountLock", "krbPasswordExpiration", "krbPrincipalExpiration", "krbLastPwdChange", "createTimestamp", "modifyTimestamp"}

func batchFilter(users []string) string {
	var b strings.Builder
	b.WriteString("(&(objectClass=posixAccount)(|")
	for _, u := range users {
		b.WriteString("(uid=" + ldap.EscapeFilter(u) + ")")
	}
	b.WriteString("))")
	return b.String()
}
func checkBatch(l *ldap.Conn, base string, users []string, now time.Time, assumeUnlockedIfMissing bool) (map[string]account, error) {
	r, err := l.Search(ldap.NewSearchRequest("cn=users,cn=accounts,"+base, ldap.ScopeSingleLevel, ldap.NeverDerefAliases, len(users)+1, 0, false, batchFilter(users), attrs, nil))
	if err != nil {
		return nil, err
	}
	if len(r.Referrals) > 0 {
		return nil, fmt.Errorf("unexpected LDAP referral")
	}
	found := map[string]account{}
	for _, e := range r.Entries {
		k := strings.ToLower(e.GetEqualFoldAttributeValue("uid"))
		if k == "" {
			return nil, fmt.Errorf("missing uid")
		}
		if _, ok := found[k]; ok {
			return nil, fmt.Errorf("duplicate uid")
		}
		found[k] = accountMetrics(e, now, assumeUnlockedIfMissing)
	}
	out := map[string]account{}
	for _, u := range users {
		a, ok := found[strings.ToLower(u)]
		if !ok {
			a = account{metrics: map[string]float64{"exists": 0}}
		}
		out[u] = a
	}
	return out, nil
}

var names = []string{"exists", "lock_known", "locked", "disabled", "temporary_lock_known", "password_expiry_known", "password_expired", "password_expiry_timestamp_seconds", "password_days_remaining", "expiry_known", "expired", "expiry_timestamp_seconds", "days_remaining", "password_last_change_timestamp_seconds", "password_age_days", "created_timestamp_seconds", "modified_timestamp_seconds", "age_days"}

type snapshot struct {
	up, success, configOK  bool
	bindUser, bindDN, host string
	last                   int64
	users                  []string
	accounts               map[string]account
}

// pollStats contains aggregate counters only; no account or LDAP identifiers.
type pollStats struct {
	checked, found, missing, failed, locked, lockUnknown, passwordExpired, passwordExpiring, passwordUnknown int
}

func summarizePoll(s snapshot) pollStats {
	var stats pollStats
	for _, u := range s.users {
		a, ok := s.accounts[u]
		if !ok {
			stats.failed++
			continue
		}
		stats.checked++
		if a.metrics["exists"] != 1 {
			stats.missing++
			continue
		}
		stats.found++
		if a.metrics["lock_known"] != 1 {
			stats.lockUnknown++
		} else if a.metrics["locked"] == 1 {
			stats.locked++
		}
		if a.metrics["password_expiry_known"] != 1 {
			stats.passwordUnknown++
		} else if a.metrics["password_expired"] == 1 {
			stats.passwordExpired++
		} else if a.metrics["password_days_remaining"] <= 14 {
			stats.passwordExpiring++
		}
	}
	return stats
}

func poll(c config, prev snapshot) (s snapshot) {
	started := time.Now()
	batchesOK, batchesFailed := 0, 0
	s = snapshot{bindUser: c.user, host: c.host, last: prev.last, users: prev.users, accounts: map[string]account{}}
	slog.Info("poll_start", "event", "poll_start")
	defer func() {
		stats := summarizePoll(s)
		status := "error"
		if s.success {
			status = "success"
		} else if batchesOK > 0 {
			status = "partial"
		}
		slog.Log(context.Background(), pollLogLevel(status), "poll_finish", "event", "poll_finish", "status", status, "duration_seconds", time.Since(started).Seconds(), "configured", len(s.users), "checked", stats.checked, "found", stats.found, "missing", stats.missing, "failed", stats.failed, "locked", stats.locked, "lock_unknown", stats.lockUnknown, "password_expired", stats.passwordExpired, "password_expiring_14d", stats.passwordExpiring, "password_unknown", stats.passwordUnknown, "batches_ok", batchesOK, "batches_failed", batchesFailed, "ldap_up", s.up, "config_ok", s.configOK)
	}()
	users, err := readUsers(c.usersFile)
	if err != nil {
		slog.Error("accounts_load", "event", "accounts_load", "status", "error", "reason", "read_or_parse_failed")
		return s
	}
	s.users = users
	s.configOK = true
	slog.Info("accounts_load", "event", "accounts_load", "status", "success", "count", len(users))
	if len(users) == 0 {
		slog.Warn("accounts_load", "event", "accounts_load", "reason", "empty_list")
	}
	l, bindDN, err := connect(c)
	if err != nil {
		return s
	}
	defer l.Close()
	s.up = true
	s.bindDN = bindDN
	base, err := discoverBase(l, c.base)
	if err != nil {
		slog.Error("ldap_base_discovery", "event", "ldap_base_discovery", "status", "error")
		return s
	}
	s.success = true
	now := time.Now()
	for i := 0; i < len(users); i += c.batchSize {
		end := min(i+c.batchSize, len(users))
		batchStarted := time.Now()
		batch, err := checkBatch(l, base, users[i:end], now, c.assumeUnlockedIfMissing)
		if err != nil {
			s.success = false
			batchesFailed++
			slog.Error("ldap_batch", "event", "ldap_batch", "status", "error", "batch", i/c.batchSize+1, "requested", end-i, "duration_seconds", time.Since(batchStarted).Seconds())
			continue
		}
		batchesOK++
		found := 0
		for u, a := range batch {
			s.accounts[u] = a
			if a.metrics["exists"] == 1 {
				found++
			}
		}
		slog.Info("ldap_batch", "event", "ldap_batch", "status", "success", "batch", i/c.batchSize+1, "requested", end-i, "found", found, "missing", end-i-found, "duration_seconds", time.Since(batchStarted).Seconds())
	}
	if s.success {
		s.last = time.Now().Unix()
	}
	return s
}
func label(s string) string {
	return strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\"", "\\\"").Replace(s)
}
func render(w http.ResponseWriter, v snapshot) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	gauge := func(n string, x float64) { fmt.Fprintf(w, "# TYPE freeipa_%s gauge\nfreeipa_%s %g\n", n, n, x) }
	fmt.Fprintln(w, "# TYPE freeipa_exporter_info gauge")
	fmt.Fprintf(w, "freeipa_exporter_info{bind_user=\"%s\",bind_dn=\"%s\",ldap_host=\"%s\"} 1\n", label(v.bindUser), label(v.bindDN), label(v.host))
	gauge("up", flag(v.up))
	gauge("poll_success", flag(v.success))
	gauge("accounts_config_success", flag(v.configOK))
	gauge("accounts_configured", float64(len(v.users)))
	gauge("last_successful_poll_timestamp_seconds", float64(v.last))
	fmt.Fprintln(w, "# TYPE freeipa_account_check_success gauge")
	for _, u := range v.users {
		_, ok := v.accounts[u]
		fmt.Fprintf(w, "freeipa_account_check_success{username=\"%s\"} %g\n", label(u), flag(ok))
	}
	for _, n := range names {
		fmt.Fprintf(w, "# TYPE freeipa_account_%s gauge\n", n)
		for _, u := range v.users {
			if x, ok := v.accounts[u].metrics[n]; ok {
				fmt.Fprintf(w, "freeipa_account_%s{username=\"%s\"} %g\n", n, label(u), x)
			}
		}
	}
	fmt.Fprintln(w, "# TYPE freeipa_account_info gauge")
	for _, u := range v.users {
		for _, email := range v.accounts[u].emails {
			fmt.Fprintf(w, "freeipa_account_info{username=\"%s\",email=\"%s\"} 1\n", label(u), label(email))
		}
	}
}
func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				a.Value = slog.TimeValue(a.Value.Time().UTC())
			}
			return a
		},
	})))
	c := load()
	slog.Info("startup", "event", "startup", "status", "success", "tls_mode", c.mode, "poll_interval", c.interval.String(), "timeout", c.timeout.String(), "batch_size", c.batchSize, "assume_unlocked_if_missing", c.assumeUnlockedIfMissing)
	var mu sync.RWMutex
	s := snapshot{bindUser: c.user, host: c.host}
	go func() {
		for {
			mu.RLock()
			prev := s
			mu.RUnlock()
			next := poll(c, prev)
			mu.Lock()
			s = next
			mu.Unlock()
			time.Sleep(c.interval)
		}
	}()
	http.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	http.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) { mu.RLock(); v := s; mu.RUnlock(); render(w, v) })
	listener, err := net.Listen("tcp", c.listen)
	if err != nil {
		fatalEvent("http_listen")
	}
	slog.Info("http_listen", "event", "http_listen", "status", "success", "endpoints", "/metrics,/healthz")
	if err := (&http.Server{ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second}).Serve(listener); err != nil && err != http.ErrServerClosed {
		fatalEvent("http_server")
	}
}
