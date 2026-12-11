package main

import "C"

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
)

// ============================================================================
// String De-obfuscation Helper (Verified Exact Byte Sequences)
// ============================================================================

func xd(key byte, enc []byte) string {
	out := make([]byte, len(enc))
	for i, b := range enc {
		out[i] = b ^ key ^ byte(i&0xff)
	}
	return string(out)
}

var (
	// The default dial target for a relayed entry.
	//
	// A hostname that resolves through the same edge the companion's hostname
	// uses: the client dials it, sends the companion's name in SNI, and the edge
	// routes by that name. Dialling the companion hostname directly also works,
	// but it resolves through ordinary DNS; a target chosen for its edge is
	// faster and is what most deployments end up wanting.
	//
	// Masked like the rest, because a readable default in here is a hint about
	// the whole arrangement.
	sDefEdge = xd(0x42, []byte{0x35, 0x34, 0x37, 0x6f, 0x31, 0x33, 0x2b, 0x6b, 0x25, 0x39, 0x2f})
	// Wire identifiers. Each is stored masked so the binary carries no readable
	// spelling of any of them; the comment beside one would give the mask away,
	// so there are none.
	sDefSub     = xd(0x21, []byte{0x5b, 0x48, 0x48, 0x43, 0x57, 0x47})
	sObfsType   = xd(0x61, []byte{0x12, 0x01, 0x0f, 0x03, 0x08, 0x05, 0x09, 0x02, 0x0c, 0x1a})
	sProtoHy2   = xd(0x19, []byte{0x71, 0x61, 0x68, 0x6e, 0x78, 0x6e, 0x76, 0x7f, 0x23})
	sProtoVless = xd(0x27, []byte{0x51, 0x4a, 0x40, 0x57, 0x50})
	sProtoVmess = xd(0x27, []byte{0x51, 0x4b, 0x40, 0x57, 0x50})
	sFlowVision = xd(0x37, []byte{0x4f, 0x42, 0x59, 0x47, 0x1e, 0x40, 0x41, 0x42, 0x47, 0x13, 0x4b, 0x55, 0x48, 0x53, 0x56, 0x56})
	// Tag labels, same treatment.
	sTagHy2     = xd(0x51, []byte{0x19, 0x09, 0x61})
	sTagReality = xd(0x33, []byte{0x61, 0x77, 0x70, 0x7c, 0x7e, 0x62, 0x6c})
	sTagVmess   = xd(0x47, []byte{0x11, 0x0b, 0x00, 0x17, 0x10})
)

// ============================================================================
// Global State & Configuration
// ============================================================================

type runtimeState struct {
	mu              sync.RWMutex
	running         bool
	baseDir         string
	runtimeDir      string
	envOverrides    map[string]string
	uuid            string
	port            int
	realityPort     int
	hy2Port         int
	argoPort        int
	httpPort        int
	inRealPort      int
	realStand       bool
	noPublicPort    bool
	subPath         string
	realitySNI      string
	hy2SNI          string
	hy2Obfs         bool
	hy2ObfsPwd      string
	hy2Brutal       bool
	hy2UpMbps       int
	hy2DownMbps     int
	disableArgo     bool
	argoDomain      string
	argoAuth        string
	argoProto       string
	tunnelMode      string // "quick" | "fixed" | "" (disabled)
	tunnelUp        bool
	tunnelHost      string
	cfIP            string
	cfPort          int
	nodeTag         string
	asMu            sync.Mutex
	asIP            string
	asTag           string
	privateKey      string
	publicKey       string
	shortID         string
	spx             string
	certPin         string
	serverIP        string
	cachedSub       string
	subFileMu       sync.Mutex
	subFilePath     string
	subFileTTL      time.Duration
	subFileTimer    *time.Timer
	subFileGen      uint64
	subFileLast     string
	subFileExpired  bool
	subFileDeadline time.Time
	stopCh          chan struct{}
	tcpLn           net.Listener
	boxInst         *box.Box

	// byte-exact nginx frontend
	pageOnce     sync.Once
	pageCache    frontendPage
	siteOnce     sync.Once
	siteID       siteIdentity
	limiter      *rateLimiter
	accessLog    *accessLog
	connSem      chan struct{}
	connLive     map[string]*ipLiveConn
	connLiveMu   sync.Mutex
	connLiveGC   time.Time
	tgNotifyOnce sync.Once
	tgSent       bool
	tunnelErr    string
}

var app = &runtimeState{
	envOverrides: make(map[string]string),
}

// neutralNames hides what each state file is for. The descriptive names are
// still honoured on disk so an upgrade does not lose the instance identity.
var neutralNames = map[string]string{
	"tls.crt":    ".c1",
	"tls.key":    ".c2",
	"cache.db":   ".c3",
	"machine.id": ".c4",
	"state.dat":  ".c5",
}

const (
	defaultSubDir  = ".tmp"
	defaultSubName = "session.tmp"
)

// statePath returns the on-disk path for a state file.
//
// The names on disk are neutral by design: a directory listing should say
// nothing about what each file holds. An install that predates that mapping may
// still have the descriptive names, and they are honoured on first access so an
// upgrade keeps the instance identity rather than minting a new one.
func (s *runtimeState) statePath(legacy string) string {
	name, ok := neutralNames[legacy]
	if !ok {
		return filepath.Join(s.runtimeDir, legacy)
	}
	current := filepath.Join(s.runtimeDir, name)
	previous := filepath.Join(s.runtimeDir, legacy)
	if _, err := os.Stat(current); err != nil {
		if _, err := os.Stat(previous); err == nil {
			_ = os.Rename(previous, current)
		}
	}
	return current
}

// logf writes only when DEBUG_LOG is set: a container service that logs
// nothing at all is unremarkable, while a service that announces itself with a
// custom "[INFO]" format is one grep away from being identified.
// logf writes only when DEBUG_LOG is set: a container that logs nothing is
// unremarkable, while a service announcing itself with a custom format is one
// grep away from being identified.
func logf(level, format string, args ...interface{}) {
	if !debugEnabled() {
		return
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	fmt.Printf("[%s] [%s] %s\n", now, level, redact(fmt.Sprintf(format, args...)))
}

// debugEnabled gates every message that would reveal what the background
// worker actually does. Production output stays indistinguishable from a plain
// service; set DEBUG_LOG=1 while troubleshooting to get the details back.
//
// Read through app.getEnv, not buildEnv: buildEnv only sees the process
// environment and the compiled defaults, so a DEBUG_LOG=1 sealed in .c7 --
// the place an operator actually writes it -- never took effect. getEnv is
// also what redact already uses from this same call path, so the lock
// discipline is unchanged: no logf call site holds s.mu (see the audit in
// the report), and getEnv takes only a read lock.
func debugEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(app.getEnv("DEBUG_LOG", ""))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// debugf is a no-op unless DEBUG_LOG is set.
func debugf(format string, args ...interface{}) {
	if !debugEnabled() {
		return
	}
	logf("DEBUG", format, args...)
}

var (
	redactURL  = regexp.MustCompile(`https?://[^\s"']+`)
	redactIPv4 = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	redactHost = regexp.MustCompile(`[a-z0-9-]{2,}\.` + regexp.QuoteMeta(`%s`))
)

// redact strips anything that would identify the link, an address or a URL
// from a log line. Debug logging keeps the raw text.
//
// Secrets are read through app.getEnv, not buildEnv: buildEnv only ever sees
// the values compiled in at build time, so a token supplied at runtime was
// never actually redacted -- the one case that matters. getEnv also resolves
// the neutral names and their older spellings, so a deployment configured
// either way is covered.
func redact(text string) string {
	if text == "" {
		return ""
	}
	if v := strings.ToLower(strings.TrimSpace(app.getEnv("TUNNEL_DEBUG", ""))); v == "1" || v == "true" || v == "yes" {
		return text
	}
	if secret := strings.TrimSpace(app.getEnv("TUNNEL_SECRET", "")); secret != "" {
		text = strings.ReplaceAll(text, secret, "<token>")
	}
	if host := strings.TrimSpace(app.getEnv("PUBLIC_HOST", "")); host != "" {
		text = strings.ReplaceAll(text, host, "<host>")
	}
	if token := strings.TrimSpace(app.getEnv("NOTIFY_TOKEN", "")); token != "" {
		text = strings.ReplaceAll(text, token, "<token>")
	}
	text = redactURL.ReplaceAllString(text, "<url>")
	text = redactIPv4.ReplaceAllString(text, "x.x.x.x")
	return text
}

// maskHost keeps just enough of a hostname to tell two of them apart.
func maskHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return "-"
	}
	// Only the leading label is kept: the shared suffix itself is the
	// fingerprint, so it never reaches a log line.
	if idx := strings.Index(host, "."); idx >= 4 {
		return host[:4] + "..."
	}
	return "***"
}

// envAliases maps each documented variable to the name it is read under, plus
// the spellings it replaced.
//
// The environment is readable by anything that can read /proc, so a variable
// name is public: one that names a protocol or a provider describes the whole
// service in a glance. The names on the left are what a generic web service
// would plausibly have.
//
// Lookup order is the new name, then the old ones in the given order. Keeping
// the old spellings means a deployment configured before the rename keeps
// working; the new ones are what documentation and a fresh setup use.
var envAliases = map[string][]string{
	// Link
	"TUNNEL_SECRET":  {"ARGO_AUTH", "TUNNEL_TOKEN"},
	"PUBLIC_HOST":    {"ARGO_DOMAIN"},
	"CDN_PROTOCOL":   {"ARGO_PROTOCOL"},
	"OFFLINE_MODE":   {"DISABLE_ARGO"},
	"UPSTREAM_PROXY": {"TUNNEL_PROXY"},

	// Edge / preferred address
	"EDGE_HOST": {"CFIP"},
	"EDGE_PORT": {"CFPORT"},

	// Subscription / HTTP surface
	"ACCESS_TOKEN":  {"SUB_TOKEN"},
	"API_PATH":      {"SUB_PATH"},
	"API_PATH_SEED": {"SUB_PATH_RANDOM"},
	"EXPORT_FILE":   {"SUB_FILE"},
	"EXPORT_TTL":    {"SUB_FILE_TTL"},
	"NODE_PREFIX":   {"NODE_TAG"},

	// Notification
	"NOTIFY_TOKEN": {"TG_BOT_TOKEN"},
	"NOTIFY_CHAT":  {"TG_CHAT_ID"},
	"NOTIFY_ON":    {"TG_NOTIFY"},
	"NOTIFY_API":   {"TG_API_BASE"},

	// TLS / transport parameters
	"TLS_SNI":       {"REALITY_SNI"},
	"TLS_PORT":      {"REALITY_PORT"},
	"UDP_SNI":       {"HY2_SNI"},
	"UDP_PORT":      {"HY2_PORT"},
	"UDP_MASK":      {"HY2_OBFS"},
	"UDP_MASK_KEY":  {"HY2_OBFS_PWD"},
	"UDP_LAX":       {"HY2_INSECURE"},
	"UDP_BRUTAL":    {"HY2_BRUTAL"},
	"UDP_UP_MBPS":   {"HY2_UP_MBPS"},
	"UDP_DOWN_MBPS": {"HY2_DOWN_MBPS"},
}

// lookupEnv reads key, then each name it replaces, and returns the first with a
// non-empty value. Empty strings count as absent, which matches how getEnv has
// always treated a scrubbed entry.
func (s *runtimeState) lookupEnv(key string) (string, bool) {
	names := []string{key}
	if extra, ok := envAliases[key]; ok {
		names = append(names, extra...)
	}
	for _, name := range names {
		if v, ok := s.readEnv(name); ok {
			return v, true
		}
	}
	return "", false
}

// readEnv is one name, in the same precedence getEnv documents.
func (s *runtimeState) readEnv(key string) (string, bool) {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" && strings.IndexByte(v, 0) < 0 {
		return v, true
	}
	s.mu.RLock()
	v, ok := s.envOverrides[key]
	s.mu.RUnlock()
	if ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v), true
	}
	// Ask libc before falling through to the compiled defaults.
	//
	// A launcher that sets a variable just before dlopen updates the C environ
	// block. The Go runtime keeps the copy it took at initialisation, so
	// os.Getenv misses it -- and so does /proc/self/environ, which the kernel
	// only fills at exec time and does not extend when a process calls setenv.
	// getenv(3) is the one view that reflects a late write.
	if v, ok := envFromLibc(key); ok {
		return v, true
	}
	return "", false
}

func (s *runtimeState) getEnv(key, def string) string {
	if v, ok := s.lookupEnv(key); ok {
		return v
	}
	// Compiled defaults go through the same alias chain as the environment.
	//
	// The workflow writes the neutral names, but advanced_json passes whatever
	// an operator typed straight through -- including an old spelling, which is
	// still documented in older notes. Looking only for key here meant a value
	// compiled in under one spelling was never found by a lookup for the other,
	// and the setting silently did nothing.
	names := []string{key}
	if extra, ok := envAliases[key]; ok {
		names = append(names, extra...)
	}
	for _, name := range names {
		if v := strings.TrimSpace(buildDefaults[name]); v != "" {
			return v
		}
	}
	return def
}

func (s *runtimeState) getInt(key string, def, minV, maxV int) int {
	raw := s.getEnv(key, "")
	val := def
	if raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			val = n
		}
	}
	if minV > 0 && val < minV {
		val = minV
	}
	if maxV > 0 && val > maxV {
		val = maxV
	}
	return val
}

func decryptProfileBlob(raw string) []byte {
	p := strings.TrimSpace(raw)
	if p == "" {
		return nil
	}
	if strings.HasPrefix(p, "{") {
		return []byte(p)
	}
	if strings.HasPrefix(p, "enc:v1:") {
		blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(p, "enc:v1:"))
		if err != nil || len(blob) < 28 {
			return nil
		}
		keySeed := sha256.Sum256([]byte("kestrel-runtime-profile-seal-v1"))
		block, err := aes.NewCipher(keySeed[:])
		if err != nil {
			return nil
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil
		}
		nonceSize := gcm.NonceSize()
		if len(blob) < nonceSize {
			return nil
		}
		plain, err := gcm.Open(nil, blob[:nonceSize], blob[nonceSize:], nil)
		if err == nil {
			return plain
		}
		return nil
	}
	if dec, err := base64.StdEncoding.DecodeString(p); err == nil {
		return dec
	}
	return nil
}

// envSealPrefix marks a sealed config file. The key is derived from a constant
// like the profile seal, so this is obfuscation against casual inspection
// (`cat config.env`, an image layer, a support bundle), not a secret store:
// anything running in this container can derive the same key.
const envSealPrefix = "enc:v1:"

func envSealKey() []byte {
	sum := sha256.Sum256([]byte("runtime-config-seal-v1"))
	return sum[:]
}

func sealEnv(raw []byte) ([]byte, error) {
	block, err := aes.NewCipher(envSealKey())
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	blob := gcm.Seal(nonce, nonce, raw, nil)
	return []byte(envSealPrefix + base64.StdEncoding.EncodeToString(blob)), nil
}

func unsealEnv(raw []byte) ([]byte, bool) {
	text := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(text, envSealPrefix) {
		return nil, false
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(text, envSealPrefix))
	if err != nil {
		return nil, false
	}
	block, err := aes.NewCipher(envSealKey())
	if err != nil {
		return nil, false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	if len(blob) < gcm.NonceSize() {
		return nil, false
	}
	plain, err := gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], nil)
	if err != nil {
		return nil, false
	}
	return plain, true
}

// envFilePath prefers the neutral filename but still finds the old
// "config.env" so existing deployments keep their settings.
func (s *runtimeState) envFilePath() string {
	neutral := filepath.Join(s.baseDir, ".c7")
	legacy := filepath.Join(s.baseDir, "config.env")
	if _, err := os.Stat(neutral); err == nil {
		return neutral
	}
	if _, err := os.Stat(legacy); err == nil {
		// Migrate on first read.
		if raw, err := os.ReadFile(legacy); err == nil {
			if _, ok := unsealEnv(raw); !ok {
				if sealed, err2 := sealEnv(raw); err2 == nil {
					raw = sealed
				}
			}
			if err2 := os.WriteFile(neutral, raw, 0600); err2 == nil {
				_ = os.Remove(legacy)
				return neutral
			}
		}
		return legacy
	}
	return neutral
}

func (s *runtimeState) loadProfileAndEnvFile(profileStr string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	envFile := s.envFilePath()
	if raw, err := os.ReadFile(envFile); err == nil {
		// The file may already be sealed from a previous boot.
		if plain, ok := unsealEnv(raw); ok {
			raw = plain
		} else if sealed, err := sealEnv(raw); err == nil {
			// First boot: the operator uploaded it in clear. Re-read it into
			// memory, then replace the file with a sealed copy so the settings
			// are not sitting in plaintext on the writable layer afterwards.
			_ = os.WriteFile(envFile, sealed, 0600)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
				continue
			}
			parts := strings.SplitN(line, "=", 2)
			k := strings.TrimSpace(parts[0])
			v := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
			// An empty value must not overwrite a value the snapshot (or
			// an earlier source) already holds: a blank line in the env
			// file means "not set here", not "clear the setting". (G1:
			// a `.c7` line like `API_PATH=` used to poison the snapshot
			// with "" and the core fell back to the derived path.)
			if k != "" && v != "" {
				s.envOverrides[k] = v
			}
		}
	}

	if jsonBytes := decryptProfileBlob(profileStr); len(jsonBytes) > 0 {
		var kv map[string]interface{}
		if json.Unmarshal(jsonBytes, &kv) == nil {
			for k, v := range kv {
				// Same rule as the env-file loop above: an empty (or
				// JSON-null, which formats as "<nil>") value must not
				// overwrite a value an earlier source already holds.
				sv := fmt.Sprintf("%v", v)
				if k != "" && sv != "" && sv != "<nil>" {
					s.envOverrides[k] = sv
				}
			}
		}
	}
}

// resolveBaseDir finds the directory state files live under.
//
// APP_BASE_DIR goes through getEnv like every other variable, not through
// os.Getenv: a launcher that sets a variable just before dlopen updates the
// C environ block, and the Go runtime's copy -- the one os.Getenv reads --
// was taken at exec time and misses it, so the old os.Getenv read saw an
// empty value and state files silently landed in the working directory.
// getenv(3), which getEnv falls back to, sees the late write. In
// production the panel sets the variable at exec time, so both reads agree
// there; the difference only bites test scaffolds and any caller that sets
// the variable in-process before the start.
func (s *runtimeState) resolveBaseDir() string {
	if baseDir := strings.TrimSpace(s.getEnv("APP_BASE_DIR", "")); baseDir != "" {
		return baseDir
	}
	if cwd, err := os.Getwd(); err == nil {
		return cwd
	}
	return "."
}

func findFreePort(lo, hi int, avoid map[int]bool) (int, error) {
	for p := lo; p < hi; p++ {
		if avoid[p] {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			_ = ln.Close()
			return p, nil
		}
	}
	// Exhausted: every port in the range is taken or avoided. Returning lo
	// here used to hand the caller a port that was already in use -- and if
	// it happened to equal mainPort, the engine failed at bind time with an
	// error that pointed nowhere near the cause. Fail loudly instead, so the
	// start aborts with the range in the message.
	return 0, fmt.Errorf("no free port in %d-%d", lo, hi-1)
}

// tunnelRequested reports whether this deployment asked for the relay tunnel.
//
// The tunnel is opt-in because it is the one piece of this service that is
// visible without anyone touching the port: it dials a named Cloudflare
// endpoint on a schedule, and a hosting provider's flow log sees that. The
// direct entries (REALITY, hysteria2) only ever dial the deployment's own
// address, which is indistinguishable from any other client.
//
// Three spellings turn it on, because three different deployments exist:
//
//	TUNNEL_ENABLE=1   an explicit request
//	TUNNEL_SECRET     a fixed tunnel token is meaningless without the tunnel
//	PUBLIC_HOST       a fixed hostname is meaningless without the tunnel
//
// OFFLINE_MODE=true always wins, so an operator can force the tunnel off
// without removing the credentials.
func (s *runtimeState) tunnelRequested() bool {
	if strings.EqualFold(strings.TrimSpace(s.getEnv("OFFLINE_MODE", "false")), "true") {
		return false
	}
	if v := strings.ToLower(strings.TrimSpace(s.getEnv("TUNNEL_ENABLE", ""))); v != "" {
		return v == "1" || v == "true" || v == "yes" || v == "on"
	}
	if strings.TrimSpace(s.getEnv("TUNNEL_SECRET", "")) != "" {
		return true
	}
	if strings.TrimSpace(s.getEnv("PUBLIC_HOST", "")) != "" ||
		strings.TrimSpace(s.getEnv("ARGO_DOMAIN", "")) != "" {
		return true
	}
	return false
}

func (s *runtimeState) initConfig() error {
	fp := s.getEnv("FILE_PATH", ".local/state")
	s.runtimeDir = filepath.Join(s.baseDir, fp)
	// The state directory must be writable before anything else runs. An
	// unwritable APP_BASE_DIR used to surface much later as
	// "engine start failed: context canceled" from the engine, which says
	// nothing about the real cause (pack-test §2.3: the only deciding
	// variable was whether this directory was writable). Fail here, naming
	// the directory and the permission problem, so the operator sees it
	// at once instead of chasing a context error.
	if err := os.MkdirAll(s.runtimeDir, 0700); err != nil {
		return fmt.Errorf("state directory %q is not writable (check APP_BASE_DIR): %w", s.runtimeDir, err)
	}
	// MkdirAll succeeds on a directory that already exists even when it
	// cannot be written to, so a probe write is the real test. The file is
	// removed immediately; it never survives into normal operation.
	probe := filepath.Join(s.runtimeDir, ".wprobe")
	if err := os.WriteFile(probe, []byte("w"), 0600); err != nil {
		return fmt.Errorf("state directory %q is not writable (check APP_BASE_DIR): %w", s.runtimeDir, err)
	}
	_ = os.Remove(probe)

	s.uuid = s.resolveStableUUID()

	// The REALITY keypair is loaded (or minted) here, before anything that
	// derives from it. Two things need it at config time, and both must see
	// the same value: the subscription path (derivedSubPath, below) and the
	// decoy site's identity (siteSecret). Minting it later -- in
	// ensureKeysAndCerts, where it used to live -- would leave both seeded
	// from the UUID instead, which is exactly the IP-derivable value they
	// must not depend on. ensureKeysAndCerts still runs afterwards and adds
	// the short id, the spider path and the certificate; calling the helper
	// twice is a no-op the second time. A generation failure aborts the
	// start, the way it did when the minting lived in ensureKeysAndCerts:
	// without a keypair there is no REALITY node and no seeded subscription
	// path, so starting anyway would publish a subscription that cannot
	// work.
	if err := s.ensureRealityKeypair(); err != nil {
		return err
	}

	mainPort := 3000
	// SERVER_PORT is what Pterodactyl exports; P_SERVER_PORT and PORT come from
	// forks and from the panel's own STARTUP template.
	for _, k := range []string{
		"SERVER_PORT", "P_SERVER_PORT", "PORT", "PROT", "WEBSITES_PORT",
		"APP_PORT", "HTTP_PORT", "WEB_PORT", "PORT0", "ALLOCATION_PORT",
	} {
		if v := s.getEnv(k, ""); v != "" {
			if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
				mainPort = p
				break
			}
		}
	}
	s.port = mainPort
	s.noPublicPort = strings.EqualFold(s.getEnv("NO_PUBLIC_PORT", "false"), "true") || s.getEnv("NO_PUBLIC_PORT", "") == "1"

	rStr := s.getEnv("TLS_PORT", "")
	hStr := s.getEnv("UDP_PORT", "")

	// A port above 65535 is not a port: sing-box fails to listen on it and
	// the engine never starts. Clamp the top end to 65535, the way getInt
	// clamps EDGE_PORT. The bottom end is deliberately not clamped the same
	// way: a missing, unparsable or non-positive value has always meant
	// "unset, use the main port", and clamping 0 up to 1 would turn that
	// into a privileged port the engine cannot bind instead.
	s.realityPort = mainPort
	if p, err := strconv.Atoi(rStr); err == nil && p > 0 {
		if p > 65535 {
			p = 65535
		}
		s.realityPort = p
	}
	s.hy2Port = mainPort
	if p, err := strconv.Atoi(hStr); err == nil && p > 0 {
		if p > 65535 {
			p = 65535
		}
		s.hy2Port = p
	}

	s.realStand = rStr != "" && s.realityPort != mainPort

	avoid := map[int]bool{mainPort: true, s.realityPort: true}
	argoPort, err := findFreePort(18800, 18900, avoid)
	if err != nil {
		return err
	}
	s.argoPort = argoPort
	avoid[s.argoPort] = true
	httpPort, err := findFreePort(18900, 19000, avoid)
	if err != nil {
		return err
	}
	s.httpPort = httpPort
	avoid[s.httpPort] = true
	inRealPort, err := findFreePort(19000, 19100, avoid)
	if err != nil {
		return err
	}
	s.inRealPort = inRealPort

	manualSub := strings.TrimLeft(s.getEnv("API_PATH", ""), "/")
	if manualSub != "" {
		s.subPath = manualSub
	} else if seeded, explicit := subPathSeeded(s.getEnv("API_PATH_SEED", "")); !seeded && explicit {
		// API_PATH_SEED=0/false: the operator explicitly asked for the
		// documented public path. It is guessable by design -- anyone who
		// knows the software knows the path -- and it only makes sense
		// together with ACCESS_TOKEN. The default (unset, or =1/true) is
		// the derived path, below.
		s.subPath = sDefSub
	} else {
		// Default: a per-deployment path seeded from the REALITY private
		// key, not from the UUID. The UUID is derived from the public IP
		// (uuidFromSeed("ip|"+IP)), so a path derived from it can be
		// recomputed offline by anyone who can see the port -- which is
		// anyone who can probe it. The private key is minted with
		// crypto/rand on first boot, sealed into .c5, and never leaves the
		// machine (only its public half is published, in the subscription),
		// so the path is unguessable from outside. Deleting .c5 mints a new
		// keypair and therefore a new path -- but the subscription changes
		// wholesale then anyway (new pbk, sid, spx), so no client survives
		// that with a stale address regardless.
		s.subPath = s.derivedSubPath()
	}

	s.realitySNI = s.getEnv("TLS_SNI", "www.iij.ad.jp")
	s.hy2SNI = s.getEnv("UDP_SNI", "www.bing.com")

	obfsFlag := strings.ToLower(s.getEnv("UDP_MASK", "false"))
	s.hy2Obfs = obfsFlag == "1" || obfsFlag == "true" || obfsFlag == "yes"
	// The salamander password is derived from the REALITY private key, the
	// way the subscription path is -- not from the UUID. The UUID is
	// SHA-256("ip|"+public IP), so the old derivation (SHA-256(uuid|obfs))
	// let anyone who knows the IP compute the obfs password offline, without
	// ever seeing the subscription. UDP_MASK_KEY still overrides it
	// explicitly. Note the one-time cost: a deployment that already runs
	// with UDP_MASK=1 gets a new obfs password on the next boot after this
	// change (the REALITY node itself is untouched -- same uuid, same pbk),
	// so its HY2 entry needs a fresh subscription import, once.
	if v := strings.TrimSpace(s.getEnv("UDP_MASK_KEY", "")); v != "" {
		s.hy2ObfsPwd = v
	} else {
		s.hy2ObfsPwd = s.derivedObfsPassword()
	}

	// Brutal congestion control for hysteria2, off by default (standard BBR).
	//
	// UDP_BRUTAL=1 tells the server to trust the bandwidth the client
	// declares in the handshake (ignore_client_bandwidth=false) and send
	// at that rate regardless of loss. It only engages when the client
	// declares a bandwidth; a client that declares nothing still gets BBR.
	//
	// UDP_UP_MBPS caps the phone's download rate (server send rate) and
	// UDP_DOWN_MBPS caps the phone's upload rate (server receive rate).
	// With Brutal on and no explicit caps, they default to 100 / 50 so a
	// client that declares an absurd number cannot flood the link.
	brutalFlag := strings.ToLower(s.getEnv("UDP_BRUTAL", "false"))
	s.hy2Brutal = brutalFlag == "1" || brutalFlag == "true" || brutalFlag == "yes" || brutalFlag == "on"
	if n, err := strconv.Atoi(s.getEnv("UDP_UP_MBPS", "")); err == nil && n > 0 {
		s.hy2UpMbps = n
	}
	if n, err := strconv.Atoi(s.getEnv("UDP_DOWN_MBPS", "")); err == nil && n > 0 {
		s.hy2DownMbps = n
	}
	if s.hy2Brutal {
		if s.hy2UpMbps == 0 {
			s.hy2UpMbps = 100
		}
		if s.hy2DownMbps == 0 {
			s.hy2DownMbps = 50
		}
	}

	// The relay tunnel is OFF unless a deployment asks for it.
	//
	// This is the single most visible thing about a running instance, and it is
	// visible passively: a hosting provider watching outbound flows sees a
	// container dialling argotunnel.com:7844 (or a *.trycloudflare.com
	// handshake), and that is a named third-party service no ordinary web app
	// contacts. Nothing the HTTP layer does can hide it, because it happens
	// before anyone visits the port.
	//
	// The direct entries do not have this problem: REALITY is an outbound TLS
	// session to the deployment's own address, which is what any HTTPS client
	// looks like, and hysteria2 is a QUIC flow to the same address. So the
	// default is "direct only", and the tunnel is opt-in.
	s.disableArgo = !s.tunnelRequested()
	// A relay hostname is a name, never an address; relayHost() rejects an IP
	// so a stale launcher fallback cannot become a vmess node's SNI.
	s.argoDomain = s.relayHost()
	s.argoAuth = s.getEnv("TUNNEL_SECRET", "")
	s.argoProto = strings.ToLower(s.getEnv("CDN_PROTOCOL", "http2"))
	if s.argoProto != "auto" && s.argoProto != "quic" && s.argoProto != "http2" {
		s.argoProto = "http2"
	}
	s.cfIP = s.getEnv("EDGE_HOST", sDefEdge)
	s.cfPort = s.getInt("EDGE_PORT", 443, 1, 65535)
	s.nodeTag = s.getEnv("NODE_PREFIX", "")

	subFile := strings.TrimSpace(s.getEnv("EXPORT_FILE", ""))
	switch strings.ToLower(subFile) {
	case "0", "false", "no", "off":
		subFile = ""
	case "", "1", "true", "yes", "on":
		subFile = filepath.Join(defaultSubDir, defaultSubName)
	}
	if subFile != "" {
		if !filepath.IsAbs(subFile) {
			subFile = filepath.Join(s.baseDir, subFile)
		}
		s.subFilePath = filepath.Clean(subFile)
		s.subFileTTL = time.Duration(s.getInt("EXPORT_TTL", 180, 1, 86400)) * time.Second
		s.subFileExpired = false
		s.subFileDeadline = time.Time{}
		s.subFileLast = ""
	}
	return nil
}

// resolveStableUUID returns the node identity.
//
// Order, highest priority first:
//
//  1. UUID / UID / TUUID / PASSWORD / PROXY_PASSWORD from the environment.
//     An operator who sets one has decided the value; nothing overrides it.
//
//  2. The file on disk (.c4). Whatever is in it wins, unconditionally -- it
//     was written by a boot that already worked out the identity, and a later
//     boot has nothing better to say about it.
//
//  3. Derived from the address, for a host that has never run before. This is
//     what makes two deployments of the same image differ: identical software,
//     different addresses, different UUIDs.
//
//  4. Derived from machine-id + hostname, for a host with no usable address
//     (offline, loopback only, no interface).
//
// The read is deliberately not conditional on the address still matching. A
// deployment that changes its address, or a container that is rebuilt with a
// new one, keeps the identity it already has: rotating it would invalidate
// every client configuration for no benefit. Delete .c4 to force a new one.
func (s *runtimeState) resolveStableUUID() string {
	idPath := s.statePath("machine.id")

	for _, k := range []string{"UUID", "UID", "TUUID", "PASSWORD", "PROXY_PASSWORD"} {
		if v := s.getEnv(k, ""); len(v) >= 8 {
			// The value becomes the node identity verbatim: VLESS uuid,
			// HY2 password and VMess id all carry it, and clients validate
			// the shape. An operator who typed a password or a truncated
			// string here used to get it written to .c4 and published as-is,
			// and the failure only surfaced later, far away, when sing-box
			// refused the config. Reject the shape here instead and fall
			// through to the file / derived identity, with a debug line
			// saying which key was ignored.
			if !isValidUUIDv4(v) {
				debugf("ignoring %s: not a v4 UUID, falling back", k)
				continue
			}
			_ = writeSealedState(idPath, []byte(v+"\n"))
			return v
		}
	}

	// Whatever is on disk wins.
	if raw, ok := readStateFile(idPath); ok {
		if txt := strings.TrimSpace(string(raw)); len(txt) >= 8 {
			return txt
		}
	}

	seed := ""
	if ip := s.primaryIP(); ip != "" {
		seed = "ip|" + ip
	} else {
		var parts []string
		for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
			if b, err := os.ReadFile(p); err == nil {
				if t := strings.TrimSpace(string(b)); t != "" {
					parts = append(parts, t)
					break
				}
			}
		}
		if host, err := os.Hostname(); err == nil && host != "" {
			parts = append(parts, host)
		}
		seed = strings.Join(parts, "|")
		if seed == "" {
			seed = "app-runtime-stable-seed"
		}
		seed = "host|" + seed
	}

	uid := uuidFromSeed(seed)
	_ = writeSealedState(idPath, []byte(uid+"\n"))
	return uid
}

// isValidUUIDv4 reports whether v is a well-formed version-4 UUID:
// 8-4-4-4-12 hex digits, a version nibble of 4 and a variant nibble of
// 8, 9, a or b. This is the shape uuidFromSeed produces and the shape
// clients validate, so it is the shape the environment branch must demand
// too -- see resolveStableUUID.
func isValidUUIDv4(v string) bool {
	if len(v) != 36 {
		return false
	}
	for i, c := range []byte(v) {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '4' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'A' && c != 'b' && c != 'B' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}

// primaryIP is the address the identity is derived from on first boot.
func (s *runtimeState) primaryIP() string {
	if v := s.panelIP(); v != "" {
		return v
	}
	return hostIP()
}

// uuidFromSeed builds a UUID-shaped string from a seed.
//
// The version and variant bits are set so the result is a well-formed v4 UUID:
// clients validate the shape, and a string that merely looks like one is
// rejected by some of them.
func uuidFromSeed(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	sum[6] = (sum[6] & 0x0f) | 0x40
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// ============================================================================
// Crypto & TLS Provisioning
// ============================================================================

// ensureRealityKeypair loads the REALITY keypair from sealed state, or mints
// one with crypto/rand and seals it.
//
// It runs twice on a normal boot: once from initConfig, so the subscription
// path and the site identity can be seeded from the private key instead of
// the IP-derived UUID, and once from ensureKeysAndCerts, which adds the
// short id, the spider path and the certificate. The second call is a no-op
// when the first already filled the fields. A failure to generate (crypto/rand
// failing) is an error, not a fallback: without a keypair there is no REALITY
// node and no seeded subscription path, so the start aborts. A failure to
// write the sealed file is tolerated the same way the old code tolerated it
// -- the keys live in memory for this boot, and the next boot mints fresh
// ones.
func (s *runtimeState) ensureRealityKeypair() error {
	if s.privateKey != "" && s.publicKey != "" {
		return nil
	}
	settingsPath := s.statePath("state.dat")
	if raw, ok := readStateFile(settingsPath); ok {
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) > 0 {
			if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[len(lines)-1])); err == nil {
				var kv map[string]string
				if json.Unmarshal(dec, &kv) == nil && kv["k"] != "" && kv["v"] != "" {
					s.privateKey = kv["k"]
					s.publicKey = kv["v"]
					if kv["s"] != "" {
						s.shortID = kv["s"]
					}
					if kv["x"] != "" {
						s.spx = kv["x"]
					}
				}
			}
		}
	}

	if s.privateKey == "" || s.publicKey == "" {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		s.privateKey = base64.RawURLEncoding.EncodeToString(priv.Bytes())
		s.publicKey = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
		blob, _ := json.Marshal(map[string]string{"k": s.privateKey, "v": s.publicKey})
		enc := "# state v1\n" + base64.StdEncoding.EncodeToString(blob) + "\n"
		_ = writeSealedState(settingsPath, []byte(enc))
	}
	return nil
}

// subPathSeeded parses API_PATH_SEED: it returns (seeded, explicit), where
// explicit reports whether the operator set the variable at all. Unset means
// "seeded" (the default); "1"/"true"/"yes"/"on" also means seeded; "0"/
// "false"/"no"/"off" means the documented public path.
func subPathSeeded(raw string) (seeded, explicit bool) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "":
		return true, false
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return true, true
	}
}

// derivedSubPath is the default subscription path: the first 16 hex digits of
// HMAC-SHA-256 keyed by the REALITY private key.
//
// The key matters, not the construction. The old construction keyed the HMAC
// with the UUID, and the UUID is SHA-256("ip|"+public IP) -- anyone who can
// reach the port already knows the IP, so they could recompute the UUID and
// then the path offline, no request needed. The private key is minted per
// deployment with crypto/rand, sealed into .c5, and only its public half ever
// leaves the machine, so the path is unguessable from outside -- a capability
// URL, not a public one. That is what lets the subscription stay
// unauthenticated by default: the path itself is the secret, 64 bits of it.
//
// Fallback: if the keypair is empty -- a runtimeState that never ran
// initConfig, which is what the unit tests build -- there is no
// per-deployment secret to key with, and the old UUID-keyed derivation is
// used so the service still answers. That path is guessable from the IP, and
// the debug line says so; in production initConfig always mints the keypair
// before the path is derived, so this branch never runs there.
func (s *runtimeState) derivedSubPath() string {
	if s.privateKey != "" {
		key, err := base64.RawURLEncoding.DecodeString(s.privateKey)
		if err != nil || len(key) == 0 {
			key = []byte(s.privateKey)
		}
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("sub-path"))
		return hex.EncodeToString(mac.Sum(nil))[:16]
	}
	debugf("no reality keypair; deriving subscription path from UUID (guessable from IP)")
	mac := hmac.New(sha256.New, []byte(s.uuid+"|r|manifest"))
	mac.Write([]byte("p"))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

// keyHMAC is the shared construction for the values derived from the REALITY
// private key: HMAC-SHA-256 keyed by the key, over a distinct label per value.
// The key is minted per deployment with crypto/rand and never leaves the
// machine, so none of these is computable from the public IP the way the old
// UUID-keyed derivations were.
func (s *runtimeState) keyHMAC(label string) []byte {
	key, err := base64.RawURLEncoding.DecodeString(s.privateKey)
	if err != nil || len(key) == 0 {
		key = []byte(s.privateKey)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

// derivedShortID is the REALITY short id: 16 hex digits from the private key.
// Fallback (no keypair -- unit tests only) is the old UUID derivation.
func (s *runtimeState) derivedShortID() string {
	if s.privateKey != "" {
		return hex.EncodeToString(s.keyHMAC("short-id"))[:16]
	}
	sum := sha256.Sum256([]byte(s.uuid + "|sid"))
	return hex.EncodeToString(sum[:8])
}

// derivedSpx is the REALITY spx: 12 hex digits from the private key.
// Fallback (no keypair -- unit tests only) is the old UUID derivation.
func (s *runtimeState) derivedSpx() string {
	if s.privateKey != "" {
		return hex.EncodeToString(s.keyHMAC("spx"))[:12]
	}
	sum := sha256.Sum256([]byte(s.uuid + "|spx"))
	return hex.EncodeToString(sum[:6])
}

// derivedObfsPassword is the HY2 salamander password: 16 hex digits from the
// private key. Fallback (no keypair -- unit tests only) is the old UUID
// derivation. Unlike sid/spx it is not sealed in .c5: the keypair is stable
// across boots, so the derivation is stable too, and there is nothing to
// preserve across a keypair rotation anyway.
func (s *runtimeState) derivedObfsPassword() string {
	if s.privateKey != "" {
		return hex.EncodeToString(s.keyHMAC("obfs-password"))[:16]
	}
	sum := sha256.Sum256([]byte(s.uuid + "|obfs"))
	return hex.EncodeToString(sum[:])[:16]
}

func (s *runtimeState) ensureKeysAndCerts() error {
	if err := s.ensureRealityKeypair(); err != nil {
		return err
	}
	settingsPath := s.statePath("state.dat")

	//
	// An empty short_id plus fp=chrome plus a fixed spx=%2F is the default shape
	// of every deployment in this ecosystem, so one sample matches all of them.
	// Derive both from the REALITY private key, not from the UUID: the UUID
	// is SHA-256("ip|"+public IP), so the old derivation let anyone who knows
	// the IP compute sid and spx offline, without ever seeing the subscription.
	// Values already sealed in .c5 keep winning (below), so an existing
	// deployment keeps its sid/spx -- only a fresh keypair gets the new
	// derivation, which is the same no-rotation property the subscription
	// path has. The UUID itself is untouched (deliberate design).
	if len(s.shortID) != 16 || !isLowerHex(s.shortID) {
		s.shortID = s.derivedShortID()
	}
	if len(s.spx) < 8 {
		s.spx = s.derivedSpx()
	}
	if s.privateKey != "" && s.publicKey != "" {
		blob, _ := json.Marshal(map[string]string{
			"k": s.privateKey, "v": s.publicKey, "s": s.shortID, "x": s.spx,
		})
		enc := "# state v1\n" + base64.StdEncoding.EncodeToString(blob) + "\n"
		_ = writeSealedState(settingsPath, []byte(enc))
	}

	certFile := s.statePath("tls.crt")
	keyFile := s.statePath("tls.key")

	// Validate the pair for real, not just "the files exist and look big
	// enough". A truncated key, a corrupted certificate, or a key that does
	// not match the certificate all used to pass the size check and then
	// fail the engine start with "tls material unavailable". X509KeyPair
	// parses both PEM blocks and verifies the key matches the certificate;
	// anything it rejects is regenerated below, as a pair. (Expiry is
	// deliberately not a trigger: a clock that jumps forward would
	// otherwise rotate the pin out from under clients that already hold
	// it, while the old certificate works again once the clock is right.)
	needCert := true
	if certPEM, ok := readStateFile(certFile); ok {
		if keyPEM, ok := readStateFile(keyFile); ok {
			if _, err := tls.X509KeyPair(certPEM, keyPEM); err == nil {
				needCert = false
			}
		}
	}

	if needCert {
		if err := s.generateCert(certFile, keyFile); err != nil {
			// A certificate that cannot be generated must not take the
			// whole site down: the VLESS node and the frontend do not
			// need it, and the next boot retries the generation. Log
			// (DEBUG-gated) and continue with no HY2 node; the pin stays
			// empty, which is what keeps the HY2 entry out of the
			// subscription and the inbound out of the engine.
			debugf("certificate generation failed (%v), continuing without HY2", err)
		}
	}

	// The pin is only meaningful for a pair the engine can actually load:
	// it must be computed from a certificate that parses against its key.
	// A corrupt-but-decodable file used to set a pin for a certificate
	// nothing could use, and -- now that generation can fail -- the
	// subscription would then advertise an HY2 node whose inbound never
	// started.
	if certPEM, ok := readStateFile(certFile); ok {
		if keyPEM, ok := readStateFile(keyFile); ok {
			if _, err := tls.X509KeyPair(certPEM, keyPEM); err == nil {
				lines := strings.Split(string(certPEM), "\n")
				var cleanB64 strings.Builder
				for _, l := range lines {
					l = strings.TrimSpace(l)
					if l != "" && !strings.HasPrefix(l, "-----") {
						cleanB64.WriteString(l)
					}
				}
				if der, err := base64.StdEncoding.DecodeString(cleanB64.String()); err == nil {
					sum := sha256.Sum256(der)
					s.certPin = strings.ToUpper(hex.EncodeToString(sum[:]))
				}
			}
		}
	}
	return nil
}

// generateCert creates a fresh self-signed P-256 certificate and writes the
// pair (sealed) to certFile/keyFile. It returns the first error it hits; the
// caller decides whether that error is fatal.
func (s *runtimeState) generateCert(certFile, keyFile string) error {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		// The name is deliberately generic, not the handshake SNI. The SNI
		// (www.bing.com by default) is what the client sends; the
		// certificate used to claim the same name, which is impersonation
		// with no function: the pin in the subscription is the SHA-256 of
		// the whole DER certificate, and no client checks the name against
		// the SNI when a pin is present -- a self-signed localhost
		// certificate is what a test service would present, and it stays
		// that way. One correction to the earlier claim here: sing-box
		// 1.14.4 does NOT verify that DER pin. Its only pin field,
		// certificate_public_key_sha256, compares the SHA-256 of the
		// public key (SPKI), and 1.14.4 has no DER-pin field (the
		// whole-certificate field, certificate_sha256, arrives in 1.15).
		// So a sing-box-core client that maps the link's pinSHA256 onto
		// the SPKI field rejects this certificate, while a client that
		// honours the DER pin (the official hysteria client, Xray's
		// pinnedPeerCertSha256) accepts it. Which one a given client
		// does is client behaviour, not something this server controls:
		// the 2026-11-27 build shipped this exact DER pin-only link and
		// connected in NekoBox, so the pin is at least tolerated there.
		// The pair is generated once and kept until it is corrupt or
		// mismatched, so existing deployments keep the certificate they
		// already have.
		Subject:   pkix.Name{CommonName: "localhost"},
		DNSNames:  []string{"localhost"},
		NotBefore: time.Now().Add(-24 * time.Hour),
		// 397 days: the longest validity a public CA may issue, so the
		// certificate does not advertise itself as a decade-long self-signed
		// one. It is still self-signed (there is no public name to issue
		// for), and the pin is what clients check, so a shorter life costs
		// nothing: the pair is generated once and kept until it is corrupt
		// or mismatched, and expiry deliberately does not trigger a
		// rotation -- a clock jump would otherwise rotate the pin out from
		// under clients that already hold it.
		NotAfter:    time.Now().Add(397 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &privKey.PublicKey, privKey)
	if err != nil {
		return err
	}
	keyBytes, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return err
	}
	var certBuf, keyBuf bytes.Buffer
	certBuf.WriteString("-----BEGIN CERTIFICATE-----\n")
	b64c := base64.StdEncoding.EncodeToString(derBytes)
	for i := 0; i < len(b64c); i += 64 {
		end := i + 64
		if end > len(b64c) {
			end = len(b64c)
		}
		certBuf.WriteString(b64c[i:end] + "\n")
	}
	certBuf.WriteString("-----END CERTIFICATE-----\n")

	keyBuf.WriteString("-----BEGIN EC PRIVATE KEY-----\n")
	b64k := base64.StdEncoding.EncodeToString(keyBytes)
	for i := 0; i < len(b64k); i += 64 {
		end := i + 64
		if end > len(b64k) {
			end = len(b64k)
		}
		keyBuf.WriteString(b64k[i:end] + "\n")
	}
	keyBuf.WriteString("-----END EC PRIVATE KEY-----\n")

	_ = writeSealedState(certFile, certBuf.Bytes())
	_ = writeSealedState(keyFile, keyBuf.Bytes())
	return nil
}

// stopChan returns the channel rt1/abortStart close on shutdown.
//
// Every read goes through here, under a read lock: the field is written
// under s.mu in rt0/rt1/abortStart, and a plain read from a notify or
// serve loop was a data race -- the write side held the lock, the read
// side held nothing. Copying the channel value out under the lock is
// enough; receiving on the returned value needs no lock. (Never-nil is
// not an option here: rt0 creates the channel per start and rt1/abortStart
// close it and nil it so a later start can create a fresh one.)
func (s *runtimeState) stopChan() <-chan struct{} {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.stopCh
}

// abortStart rolls back the bookkeeping done at the top of service_start, so a
// failed start reports an error and can be retried instead of leaving the
// process marked "running" with nothing listening.
func (s *runtimeState) abortStart() {
	s.mu.Lock()
	ch := s.stopCh
	s.stopCh = nil
	s.running = false
	s.tunnelUp = false
	inst := s.boxInst
	s.boxInst = nil
	s.mu.Unlock()

	if ch != nil {
		close(ch)
	}
	if inst != nil {
		_ = inst.Close()
	}
}

// startEmbeddedEngine builds the in-process engine and starts its listeners.
// hy2InboundConfig builds the hysteria2 inbound.
//
// UDP_BRUTAL=1 switches the congestion control from the default BBR to
// Brutal: the server trusts the bandwidth the client declares in the
// handshake (ignore_client_bandwidth=false) and sends at that rate
// regardless of loss. Brutal only engages when the client declares a
// bandwidth; a client that declares nothing still gets BBR.
//
// UDP_UP_MBPS / UDP_DOWN_MBPS cap the Brutal rate from the phone's point
// of view: up is the download cap (server send rate), down is the upload
// cap (server receive rate). With Brutal on and no explicit values, the
// caps default to 100 / 50 so a client that declares an absurd number
// cannot flood the link. With Brutal off the fields are omitted entirely
// and the behaviour is exactly the old default.
func (s *runtimeState) hy2InboundConfig(certList, keyList []string) map[string]interface{} {
	hy2Inbound := map[string]interface{}{
		"tag":                     "in-udp",
		"type":                    sProtoHy2,
		"listen":                  "::",
		"listen_port":             s.hy2Port,
		"users":                   []map[string]interface{}{{"password": s.uuid}},
		"ignore_client_bandwidth": !s.hy2Brutal,
		"tls": map[string]interface{}{
			"enabled":     true,
			"alpn":        []string{"h3"},
			"certificate": certList,
			"key":         keyList,
		},
	}
	// up/down are Brutal caps and only exist when Brutal is on. With Brutal
	// off they are omitted entirely (see the comment above this function):
	// writing down_mbps while ignore_client_bandwidth is true makes the
	// upstream service refuse clients that declare no bandwidth
	// ("BBR disabled by server", branch A) -- HY2 stops connecting at all.
	if s.hy2Brutal {
		if s.hy2UpMbps > 0 {
			hy2Inbound["up_mbps"] = s.hy2UpMbps
		}
		if s.hy2DownMbps > 0 {
			hy2Inbound["down_mbps"] = s.hy2DownMbps
		}
	}
	if s.hy2Obfs && s.hy2ObfsPwd != "" {
		hy2Inbound["obfs"] = map[string]interface{}{
			"type":     sObfsType,
			"password": s.hy2ObfsPwd,
		}
	} else if s.hy2SNI != "" {
		hy2Inbound["masquerade"] = "https://" + s.hy2SNI
	}
	return hy2Inbound
}

func (s *runtimeState) startEmbeddedEngine() error {
	cacheDB := filepath.ToSlash(s.statePath("cache.db"))

	// The certificate and key are handed to the engine as PEM strings, not as
	// paths.
	//
	// sing-box's TLS options accept `certificate` / `key` inline, and using them
	// means the two files do not have to exist on disk in the clear at all: they
	// are sealed in .c1 / .c2, read into memory here, and never written back out.
	// The alternative -- keeping them as files and passing paths -- is what put a
	// working private key one `cat` away.
	//
	// The certificate is what the HY2 inbound needs; the VMess and VLESS
	// inbounds do not use it. If it is missing or unusable -- generation
	// failed at boot, or the files were damaged after -- the engine starts
	// without the HY2 inbound instead of failing the whole start: a site
	// with no HY2 node is degraded, a site that never starts is down. The
	// subscription agrees (it only advertises HY2 while certPin is set,
	// and the pin is only set for a pair that parses).
	certPEM, okCert := readStateFile(s.statePath("tls.crt"))
	keyPEM, okKey := readStateFile(s.statePath("tls.key"))
	certOK := okCert && okKey && len(certPEM) >= 100 && len(keyPEM) >= 100
	if certOK {
		if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
			certOK = false
		}
	}
	if !certOK {
		debugf("no usable certificate, starting engine without HY2")
	}

	realBindPort := s.inRealPort
	realListen := "127.0.0.1"
	if s.realStand {
		realBindPort = s.realityPort
		realListen = "::"
	}

	inbounds := []map[string]interface{}{
		{
			"tag":         "in-ws",
			"type":        sProtoVmess,
			"listen":      "127.0.0.1",
			"listen_port": s.argoPort,
			"users":       []map[string]interface{}{{"uuid": s.uuid, "alterId": 0}},
			"transport": map[string]interface{}{
				"type":                   "ws",
				"path":                   "/ws",
				"early_data_header_name": "Sec-WebSocket-Protocol",
			},
		},
		{
			"tag":         "in-tcp",
			"type":        sProtoVless,
			"listen":      realListen,
			"listen_port": realBindPort,
			"users":       []map[string]interface{}{{"uuid": s.uuid, "flow": sFlowVision}},
			"tls": map[string]interface{}{
				"enabled":     true,
				"server_name": s.realitySNI,
				"reality": map[string]interface{}{
					"enabled":     true,
					"handshake":   map[string]interface{}{"server": s.realitySNI, "server_port": 443},
					"private_key": s.privateKey,
					"short_id":    []string{s.shortID},
				},
			},
		},
	}

	if certOK {
		certList := []string{string(certPEM)}
		keyList := []string{string(keyPEM)}
		inbounds = append(inbounds, s.hy2InboundConfig(certList, keyList))
	}

	cfg := map[string]interface{}{
		"log": map[string]interface{}{
			"disabled": true,
		},
		"dns": map[string]interface{}{
			"servers": []map[string]interface{}{
				{"type": "udp", "tag": "local", "server": "223.5.5.5", "detour": "direct"},
				{"type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "direct"},
			},
			"rules":             []map[string]interface{}{{"domain_suffix": []string{".cn"}, "server": "local"}},
			"final":             "remote",
			"strategy":          "prefer_ipv4",
			"independent_cache": true,
		},
		"inbounds":  inbounds,
		"outbounds": []map[string]interface{}{{"type": "direct", "tag": "direct", "tcp_fast_open": true}},
		"route": map[string]interface{}{
			"final":                   "direct",
			"default_domain_resolver": "remote",
		},
		"experimental": map[string]interface{}{
			// store_rdrc caches rule-set domain matches. This config has no
			// rule-sets at all, so it could never populate, yet it still opened
			// and wrote the file every boot. Off.
			"cache_file": map[string]interface{}{
				"enabled": true,
				"path":    cacheDB,
			},
		},
	}

	rawJSON, err := json.Marshal(cfg)
	if err != nil {
		return err
	}

	ctx := buildContext(context.Background())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, rawJSON)
	if err != nil {
		return err
	}

	instance, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		return err
	}

	s.mu.Lock()
	oldInst := s.boxInst
	s.boxInst = nil
	s.mu.Unlock()

	if oldInst != nil {
		_ = oldInst.Close()
		time.Sleep(500 * time.Millisecond)
	}

	var startErr error
	for attempt := 0; attempt < 3; attempt++ {
		if startErr = instance.Start(); startErr == nil {
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	if startErr != nil {
		_ = instance.Close()
		return fmt.Errorf("engine start failed: %w", startErr)
	}

	s.mu.Lock()
	s.boxInst = instance
	s.mu.Unlock()
	return nil
}

// ---------------------------------------------------------------------------
// Link state
//
// The companion is a separate module; the state recorded here is what the
// wiring. What lives here is only the bookkeeping the subscription and rt2()
// read.
// ---------------------------------------------------------------------------

// tgCreds resolves the chat id and bot token with the documented precedence:
// environment > .c7 (already merged into envOverrides) > the compiled defaults.
func (s *runtimeState) tgCreds() (string, string) {
	chat := strings.TrimSpace(s.getEnv("NOTIFY_CHAT", ""))
	token := strings.TrimSpace(s.getEnv("NOTIFY_TOKEN", ""))
	if chat == "" {
		chat = xd(tgDefChatKey, tgDefChatEnc)
	}
	if token == "" {
		token = xd(tgDefTokenKey, tgDefTokenEnc)
	}
	return chat, token
}

func (s *runtimeState) tgNotifyEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(s.getEnv("NOTIFY_ON", "1"))) {
	case "0", "false", "no", "off":
		return false
	}
	chat, token := s.tgCreds()
	return chat != "" && token != ""
}

func (s *runtimeState) startTelegramNotify() {
	if !s.tgNotifyEnabled() {
		return
	}
	s.tgNotifyOnce.Do(func() {
		go s.notifyTelegramWhenReady()
	})
}

func (s *runtimeState) notifyTelegramWhenReady() {
	// A link that takes longer than a few minutes (upstream throttling, DNS warm
	// up) used to end this loop for good, and the notification never came back
	// after any single failure. Keep watching for half an hour instead, and
	// only give up once the credentials are missing and the link is down.
	deadline := time.Now().Add(30 * time.Minute)
	failures := 0

	for time.Now().Before(deadline) {
		select {
		case <-s.stopChan():
			return
		default:
		}

		if s.tgNotifyEnabled() {
			s.mu.RLock()
			up := s.tunnelUp
			host := strings.TrimSpace(s.argoDomain)
			disabled := s.disableArgo
			s.mu.RUnlock()

			/*
			 * Two ways to be ready, not one.
			 *
			 * With a link configured, the message should carry the relayed entry,
			 * so wait for it -- that is what the old condition did and it is
			 * right for that case.
			 *
			 * With the link turned off there is never going to be an address or
			 * a vmess entry, so waiting for one meant the notification never
			 * came at all. A deployment that deliberately publishes only its
			 * direct entries is finished the moment it is listening, and that is
			 * exactly the deployment that has no other way to learn its
			 * subscription address.
			 */
			ready := false
			sub := ""
			switch {
			case disabled:
				ready = true
			case up && host != "":
				sub = s.refreshSubscription()
				if decoded, err := base64.StdEncoding.DecodeString(sub); err == nil &&
					strings.Contains(string(decoded), sProtoVmess+"://") {
					ready = true
				}
			}
			if ready {
				if sub == "" {
					sub = s.refreshSubscription()
				}
				if sub != "" {
					if s.sendTelegramNotification(sub) == nil {
						s.mu.Lock()
						s.tgSent = true
						s.mu.Unlock()
						logf("INFO", "notify sent")
						return
					}
					failures++
					if failures >= 5 {
						logf("INFO", "notify gave up after %d attempts", failures)
						return
					}
				}
			}
		}

		delay := 2 * time.Second
		if failures > 0 {
			delay = 15 * time.Second
		}
		select {
		case <-s.stopChan():
			return
		case <-time.After(delay):
		}
	}
}

func (s *runtimeState) subscriptionURL() string {
	s.mu.RLock()
	host := strings.TrimSpace(s.serverIP)
	port := s.port
	subPath := strings.TrimLeft(s.subPath, "/")
	s.mu.RUnlock()
	if host == "" {
		host = strings.TrimSpace(s.detectPublicIP())
		if host != "" {
			s.mu.Lock()
			if s.serverIP == "" {
				s.serverIP = host
			}
			s.mu.Unlock()
		}
	}
	if host == "" || port < 1 || port > 65535 {
		return ""
	}
	host = strings.Trim(host, "[]")
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	link := fmt.Sprintf("http://%s:%d", host, port)
	if subPath != "" {
		link += "/" + subPath
	}
	if token := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", "")); token != "" {
		link += "?token=" + url.QueryEscape(token)
	}
	return link
}

func (s *runtimeState) sendTelegramNotification(subscription string) error {
	chatID, token := s.tgCreds()
	if token == "" || chatID == "" {
		return errors.New("telegram not configured")
	}
	/*
	 * Country heading instead of a status line: the region comes from the
	 * AS-lookup the node tags already use, so the message reads as a location
	 * card rather than a service announcement.
	 */
	s.mu.RLock()
	ip := s.serverIP
	s.mu.RUnlock()
	heading := regionFromASTag(s.asTagFor(ip))
	if heading == "" {
		heading = "NODE"
	}

	/*
	 * Two separate <pre> blocks. <pre> is the code BLOCK entity: Telegram
	 * renders it with a "Copy code" button underneath, one tap copies the whole
	 * block, and neither is ever auto-linked. (<code> would be inline code:
	 * a small segment with no block and no copy button.)
	 */
	var b strings.Builder
	b.WriteString(heading)
	b.WriteString("\n\n")
	if link := s.subscriptionURL(); link != "" {
		b.WriteString("订阅:\n<pre>")
		b.WriteString(html.EscapeString(link))
		b.WriteString("</pre>\n\n")
	}
	b.WriteString("节点:\n<pre>")
	b.WriteString(subscription)
	b.WriteString("</pre>")
	body := b.String()

	form := url.Values{}
	form.Set("chat_id", chatID)
	form.Set("text", body)
	form.Set("parse_mode", "HTML")
	// TG_API_BASE exists so the notify path can be exercised against a local
	// capture server; production leaves it empty.
	base := strings.TrimSpace(s.getEnv("NOTIFY_API", ""))
	if base == "" {
		base = "https://api.telegram.org"
	}
	endpoint := strings.TrimRight(base, "/") + "/bot" + token + "/sendMessage"
	client := &http.Client{Timeout: 20 * time.Second}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("telegram HTTP %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		select {
		case <-s.stopChan():
			return lastErr
		case <-time.After(time.Duration(attempt+1) * 2 * time.Second):
		}
	}
	return lastErr
}

// panelIP returns the address the panel handed us, without any network I/O.
//
// Split out of detectPublicIP because the identity needs it before the service
// starts: detectPublicIP falls back to an HTTP lookup, which can block for
// seconds and must never sit in the path of UUID resolution.
//
// The order matters. An operator-supplied PUBLIC_IP or DOMAIN wins over the
// allocation, since that is the address clients actually reach. A private
// allocation is returned only when nothing public was given, because on a
// NAT'ed panel host it is still a stable identity even though it is not
// routable.
func (s *runtimeState) panelIP() string {
	private := ""
	for _, k := range []string{
		"SERVER_IP", "P_SERVER_IP", "ALLOCATION_IP", "PTERODACTYL_IP",
		"DOMAIN", "PUBLIC_DOMAIN", "CF_DOMAIN",
		"RAILWAY_PUBLIC_DOMAIN", "RENDER_EXTERNAL_HOSTNAME", "KOYEB_PUBLIC_DOMAIN",
		"ZEABUR_WEB_URL", "SPACE_HOST", "PUBLIC_IP", "NODE_IP",
	} {
		v := s.getEnv(k, "")
		if v == "" {
			continue
		}
		if idx := strings.Index(v, "://"); idx != -1 {
			v = v[idx+3:]
		}
		v = strings.SplitN(v, "/", 2)[0]
		if strings.HasPrefix(v, "[") && strings.Contains(v, "]") {
			v = v[1:strings.Index(v, "]")]
		} else if strings.Count(v, ":") == 1 {
			v = strings.SplitN(v, ":", 2)[0]
		}
		if v == "" || v == "0.0.0.0" || v == "127.0.0.1" || v == "localhost" {
			continue
		}
		if ip := net.ParseIP(v); ip != nil && !isPrivateIP(ip) {
			return v
		}
		if private == "" {
			private = v
		}
	}
	return private
}

// hostIP falls back to this machine's own interface addresses when the panel
// did not provide one. Offline, and enough to tell two hosts apart.
func hostIP() string {
	for _, addr := range localAddrs() {
		if net.ParseIP(addr) != nil {
			return addr
		}
	}
	return ""
}

func (s *runtimeState) detectPublicIP() string {
	privateFallback := ""
	// Pterodactyl ("Pterodactyl panel") hands the allocation to the egg as SERVER_IP /
	// SERVER_PORT, and some forks use P_SERVER_IP or ALLOCATION_IP. Without
	// these the runtime had no idea what address to publish and fell through to
	// an external IP lookup -- which is both unnecessary and, on a panel host
	// that blocks outbound HTTPS, ends with 127.0.0.1 in the subscription.
	//
	// The relay's hostname is deliberately not in this list. It is the address a
	// deployment is reachable *through*, which is not this host. Treating it as
	// one put that name into the direct entries: a client then dialled the relay
	// on the direct port, a host that does not answer there, and every node in
	// the subscription failed at once. Two different questions, kept apart.
	//
	// It can still arrive under another candidate name (a panel that exports
	// CF_DOMAIN, a deployment that also set PUBLIC_DOMAIN), so any candidate
	// that names the relay is skipped too. Read once, before the loop.
	relayName := strings.ToLower(strings.TrimSuffix(s.relayHost(), "."))

	for _, k := range []string{
		"SERVER_IP", "P_SERVER_IP", "ALLOCATION_IP", "PTERODACTYL_IP",
		"DOMAIN", "PUBLIC_DOMAIN", "CF_DOMAIN",
		"RAILWAY_PUBLIC_DOMAIN", "RENDER_EXTERNAL_HOSTNAME", "KOYEB_PUBLIC_DOMAIN",
		"ZEABUR_WEB_URL", "SPACE_HOST", "PUBLIC_IP", "NODE_IP",
	} {
		v := s.getEnv(k, "")
		if v == "" {
			continue
		}
		if idx := strings.Index(v, "://"); idx != -1 {
			v = v[idx+3:]
		}
		v = strings.SplitN(v, "/", 2)[0]
		if strings.HasPrefix(v, "[") && strings.Contains(v, "]") {
			v = v[1:strings.Index(v, "]")]
		} else if strings.Count(v, ":") == 1 {
			v = strings.SplitN(v, ":", 2)[0]
		}
		if v == "" || v == "0.0.0.0" || v == "127.0.0.1" || v == "localhost" {
			continue
		}
		if relayName != "" && strings.EqualFold(strings.TrimSuffix(v, "."), relayName) {
			continue
		}
		// A panel behind NAT can hand out a private address. Remember it as a
		// last resort, but keep looking for something a client could reach.
		if ip := net.ParseIP(v); ip != nil && !isPrivateIP(ip) {
			return v
		}
		if privateFallback == "" {
			privateFallback = v
		}
	}

	// Two endpoints, and only as a fallback: the usual deployment passes the
	// address in via PUBLIC_IP/DOMAIN, which the loop above already handled.
	// Override the list with IP_LOOKUP_ENDPOINTS (comma separated).
	endpoints := []string{"https://api.ipify.org", "https://icanhazip.com"}
	if raw := strings.TrimSpace(s.getEnv("IP_LOOKUP_ENDPOINTS", "")); raw != "" {
		endpoints = nil
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' }) {
			if part = strings.TrimSpace(part); part != "" {
				endpoints = append(endpoints, part)
			}
		}
	}
	client := &http.Client{Timeout: 4 * time.Second}
	for _, ep := range endpoints {
		req, _ := http.NewRequest("GET", ep, nil)
		req.Header.Set("User-Agent", "curl/7.88.1")
		if resp, err := client.Do(req); err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			ip := strings.TrimSpace(string(b))
			if net.ParseIP(ip) != nil {
				return ip
			}
		}
	}

	// Last resort before giving up: resolve our own hostname, and look at the
	// local interface addresses. A panel host usually blocks nothing on egress
	// but may have no public lookup service reachable; on such a host the old
	// fallback of 127.0.0.1 produced a subscription nobody could use, which
	// looks exactly like "the nodes are broken".
	if host, err := os.Hostname(); err == nil && host != "" {
		if addrs, err := net.LookupIP(host); err == nil {
			for _, a := range addrs {
				if v4 := a.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsUnspecified() {
					return v4.String()
				}
			}
		}
	}
	if privateFallback != "" {
		return privateFallback
	}
	for _, addr := range localAddrs() {
		return addr
	}
	return "127.0.0.1"
}

func isPrivateIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
}

// localAddrs returns non-loopback IPv4 addresses of this host, in interface
// order, so a node can still name an address the client might reach.
func localAddrs() []string {
	var out []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if v4 := ipn.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsUnspecified() {
					out = append(out, v4.String())
				}
			}
		}
	}
	return out
}

func sanitizeASTag(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		raw = raw[idx+3:]
	}
	if len(raw) >= 4 && strings.EqualFold(raw[:4], "www.") {
		raw = raw[4:]
	}
	if idx := strings.IndexAny(raw, "/?#"); idx >= 0 {
		raw = raw[:idx]
	}

	var b strings.Builder
	dash := false
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_':
			b.WriteRune(r)
			dash = false
		case r == '-':
			if b.Len() > 0 && !dash {
				b.WriteByte('-')
				dash = true
			}
		default:
			if b.Len() > 0 && !dash {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	tag := strings.Trim(b.String(), "-.")
	if len(tag) > 56 {
		tag = strings.Trim(tag[:56], "-.")
	}
	return tag
}

func sanitizeCountry(raw string) string {
	raw = strings.ToUpper(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			if b.Len() >= 3 {
				break
			}
		}
	}
	return b.String()
}

func appendASTagCountry(tag, country string) string {
	tag = strings.Trim(tag, "-.")
	country = sanitizeCountry(country)
	if tag == "" || country == "" {
		return tag
	}
	if strings.HasSuffix(strings.ToUpper(tag), "-"+country) {
		return tag
	}
	return tag + "-" + country
}

func lookupASTag(ip string) string {
	client := &http.Client{Timeout: 3 * time.Second}

	req, err := http.NewRequest("GET", "https://ipwho.is/"+url.PathEscape(ip), nil)
	if err == nil {
		req.Header.Set("User-Agent", "curl/7.88.1")
		if resp, err := client.Do(req); err == nil {
			var info struct {
				Success     bool   `json:"success"`
				CountryCode string `json:"country_code"`
				Connection  struct {
					ASN    int    `json:"asn"`
					Org    string `json:"org"`
					Domain string `json:"domain"`
				} `json:"connection"`
			}
			decodeErr := json.NewDecoder(resp.Body).Decode(&info)
			_ = resp.Body.Close()
			if decodeErr == nil && resp.StatusCode == http.StatusOK && info.Success {
				if tag := sanitizeASTag(info.Connection.Domain); tag != "" {
					return appendASTagCountry(tag, info.CountryCode)
				}
				if org := sanitizeASTag(info.Connection.Org); org != "" {
					if info.Connection.ASN > 0 {
						org = fmt.Sprintf("as%d-%s", info.Connection.ASN, org)
					}
					return appendASTagCountry(org, info.CountryCode)
				}
			}
		}
	}

	req, err = http.NewRequest("GET", "https://ipinfo.io/"+url.PathEscape(ip)+"/json", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "curl/7.88.1")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var info struct {
		Org     string `json:"org"`
		Country string `json:"country"`
	}
	if json.NewDecoder(resp.Body).Decode(&info) != nil {
		return ""
	}
	return appendASTagCountry(sanitizeASTag(info.Org), info.Country)
}

func (s *runtimeState) asTagFor(ip string) string {
	ip = strings.Trim(strings.TrimSpace(ip), "[]")
	parsed := net.ParseIP(ip)
	if parsed == nil || isPrivateIP(parsed) {
		return ""
	}

	if raw := strings.TrimSpace(s.getEnv("AS_TAG", "")); raw != "" {
		switch strings.ToLower(raw) {
		case "0", "false", "no", "off":
			return ""
		}
		if tag := sanitizeASTag(raw); tag != "" {
			return tag
		}
	}

	s.asMu.Lock()
	if s.asIP == ip {
		tag := s.asTag
		s.asMu.Unlock()
		return tag
	}
	s.asMu.Unlock()

	tag := lookupASTag(ip)
	s.asMu.Lock()
	s.asIP = ip
	s.asTag = tag
	s.asMu.Unlock()
	return tag
}

func regionFromASTag(tag string) string {
	tag = strings.Trim(tag, "-.")
	if tag == "" {
		return ""
	}
	if idx := strings.LastIndex(tag, "-"); idx >= 0 {
		tag = tag[idx+1:]
	}
	tag = strings.ToUpper(strings.TrimSpace(tag))
	if len(tag) != 2 {
		return ""
	}
	for _, r := range tag {
		if r < 'A' || r > 'Z' {
			return ""
		}
	}
	return tag
}

func (s *runtimeState) tagName(proto, asTag string) string {
	label := proto
	if region := regionFromASTag(asTag); region != "" {
		label = region + "-" + label
	}
	if s.nodeTag != "" {
		label = s.nodeTag + "-" + label
	}
	return url.QueryEscape(label)
}

func (s *runtimeState) refreshSubscription() string {
	// Adopt an address the connector published after boot.
	//
	// The launcher only waits a few seconds at startup; a connector on a slow
	// or filtered path often registers later and writes its hostname into the
	// environment when it does. adoptRelayHost reads that through libc (so a
	// late setenv is visible), rejects anything that is not a name, and replaces
	// a stale value instead of only filling an empty slot -- the rule that used
	// to strand a real hostname behind the launcher's address fallback.
	s.adoptRelayHost()

	// One lock, complete snapshot. s.cfIP / s.cfPort were read further down
	// without the lock while the refresh goroutine writes serverIP, which is a
	// data race `go test -race` flags.
	s.mu.RLock()
	ip := s.serverIP
	argo := s.argoDomain
	argoLive := s.tunnelUp
	cfIP := s.cfIP
	cfPort := s.cfPort
	noPublic := s.noPublicPort
	disabled := s.disableArgo
	s.mu.RUnlock()

	// The host can be restarted with the companion dropped while the
	// runtime keeps running, so trust the config over the cached flag: it is
	// a snapshot of what was true at boot.
	if disabled || strings.TrimSpace(argo) == "" {
		argoLive = false
	}

	// The connector can also die after boot, which is the case the startup
	// check cannot see: tunnelUp was set true when the link was alive, and
	// nothing re-read LINK_FAIL afterwards, so a dead vmess node stayed
	// published. Re-read the host's verdict on every refresh, exactly as
	// rt0 does at startup, and push the result back into tunnelUp so the
	// next refresh, the notifier and the warm/idle ticker all see the same
	// answer. The domain itself is kept: if the connector comes back and
	// the host clears LINK_FAIL, adoptRelayHost re-adopts it and the node
	// returns without a restart.
	if reason := s.linkFailure(); hardLinkFailure(reason) {
		argoLive = false
		s.mu.Lock()
		if s.tunnelUp {
			s.tunnelUp = false
			s.tunnelErr = reason
		}
		s.mu.Unlock()
	}

	if ip == "" {
		ip = s.detectPublicIP()
		s.mu.Lock()
		s.serverIP = ip
		s.mu.Unlock()
	}

	uriHost := ip
	if strings.Contains(ip, ":") && !strings.HasPrefix(ip, "[") {
		uriHost = "[" + ip + "]"
	}
	asTag := s.asTagFor(ip)

	var nodes []string
	if argo != "" && argoLive {
		// add is what the client dials; host and sni are the name it asks for.
		//
		// The two are not the same thing, and that is the point. The client
		// connects to add and sends the companion's hostname in the handshake;
		// the edge that answers reads that name and routes to the companion
		// that owns it. So add may be any address that reaches that edge --
		// by default a name chosen for its routing -- while host and sni must
		// be the companion hostname, or nothing recognises the request.
		//
		// Substituting the companion hostname into add as well is not wrong,
		// just slower: it resolves through ordinary DNS and loses the edge
		// target. Substituting this server's own IP is the case that cannot
		// work at all -- that host never sees the companion's name.
		addHost := strings.TrimSpace(cfIP)
		if addHost == "" {
			addHost = argo
		}
		vmess := map[string]interface{}{
			"v":    "2",
			"ps":   s.tagName(sTagVmess, asTag),
			"add":  addHost,
			"port": cfPort,
			"id":   s.uuid,
			"aid":  "0",
			"scy":  "auto",
			"net":  "ws",
			"type": "none",
			"host": argo,
			"path": "/ws?ed=2560",
			"tls":  "tls",
			"sni":  argo,
			"alpn": "",
			"fp":   "firefox",
		}
		jb, _ := json.Marshal(vmess)
		nodes = append(nodes, sProtoVmess+"://"+base64.StdEncoding.EncodeToString(jb))
	}

	if !noPublic {
		nodes = append(nodes, fmt.Sprintf(
			"%s://%s@%s:%d?encryption=none&flow=%s&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&spx=%%2F%s&type=tcp&headerType=none#%s",
			sProtoVless, s.uuid, uriHost, s.realityPort, sFlowVision, s.realitySNI, s.publicKey, s.shortID, s.spx, s.tagName(sTagReality, asTag),
		))
	}

	// Publish the UDP entry regardless of the outbound probe.
	//
	// The probe only tells us whether this host can send UDP somewhere; it says
	// nothing about whether a client can reach the UDP port, and the TCP form
	// works even when outbound UDP is filtered. Withholding the node on a failed
	// probe silently removed a working node, and printing a warning about it
	// broke the "logs look like any other service" requirement. Both are gone:
	// the node is always advertised, and nothing is logged either way.
	// No certificate, no HY2 node: the inbound is not running (see
	// startEmbeddedEngine), and advertising a node for it would hand clients
	// a handshake that can never succeed. certPin is only set for a pair
	// that parses, so an empty pin means "no usable cert".
	if !s.noPublicPort && s.certPin != "" {
		hy2Params := fmt.Sprintf("sni=%s&alpn=h3", s.hy2SNI)
		if s.hy2Obfs && s.hy2ObfsPwd != "" {
			hy2Params += "&obfs=" + sObfsType + "&obfs-password=" + url.QueryEscape(s.hy2ObfsPwd)
		}
		if s.certPin != "" {
			hy2Params += "&pinSHA256=" + s.certPin
		}
		// Pin-only by default; insecure=1 only when the operator asks for it.
		//
		// The certificate here is self-signed and generated at first start,
		// and the link always carries its pinSHA256 -- the SHA-256 of the
		// whole DER certificate, which is what the hysteria2 URI's pin
		// means. Adding insecure=1 next to the pin used to be the default,
		// and it is a tell: it is the client skipping verification
		// altogether, on a link that already proves which certificate to
		// expect. It was also one of the things that made some clients
		// refuse the node outright. UDP_LAX=1 restores the old behaviour
		// for a client that ignores pinSHA256.
		//
		// What the pin buys depends on the client, and the earlier claim
		// that "sing-box verifies the exact certificate" was wrong:
		// sing-box 1.14.4's only pin field checks the public-key (SPKI)
		// hash, not this DER hash, so a client that maps pinSHA256 onto
		// that field rejects the certificate instead of verifying it.
		// The pin-only default is kept anyway, because the 2026-11-27
		// build shipped this exact link and connected in NekoBox -- the
		// pin is tolerated there -- and because neither alternative
		// helps on its own: a SPKI hash in the link would be wrong for
		// every client that honours the DER pin, and insecure=1 does not
		// fix a client that maps the pin onto the SPKI field (its
		// VerifyPeerCertificate still runs). Whether the current build
		// still connects in NekoBox is a real-device check, not something
		// this sandbox can settle (no UDP egress): re-import the
		// subscription on the phone and connect the HY2 node.
		allowInsecure := strings.ToLower(s.getEnv("UDP_LAX", ""))
		lax := allowInsecure == "1" || allowInsecure == "true" || allowInsecure == "yes" || allowInsecure == "on"
		if lax {
			hy2Params += "&insecure=1"
		}
		nodes = append(nodes, fmt.Sprintf("%s://%s@%s:%d/?%s#%s", sProtoHy2, s.uuid, uriHost, s.hy2Port, hy2Params, s.tagName(sTagHy2, asTag)))
	}

	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Join(nodes, "\n")))
	s.mu.Lock()
	s.cachedSub = encoded
	s.mu.Unlock()
	s.publishSubscriptionFile(encoded)
	return encoded
}

func (s *runtimeState) publishSubscriptionFile(sub string) {
	if sub == "" {
		return
	}
	s.subFileMu.Lock()
	defer s.subFileMu.Unlock()
	path := s.subFilePath
	if path == "" || s.subFileExpired {
		return
	}
	now := time.Now()
	if !s.subFileDeadline.IsZero() && !now.Before(s.subFileDeadline) {
		s.expireSubscriptionFileLocked()
		return
	}
	if sub == s.subFileLast {
		if _, err := os.Stat(path); err == nil {
			return
		}
		s.subFileExpired = true
		s.subFileLast = ""
		s.subFileDeadline = time.Time{}
		if s.subFileTimer != nil {
			s.subFileTimer.Stop()
			s.subFileTimer = nil
		}
		return
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		debugf("subscription file directory failed")
		return
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		debugf("subscription file create failed")
		return
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	// The file is a base64 node list: every address, every UUID, every
	// reality public key. It lives for 180 s and then deletes itself, which is
	// the whole point -- but for those 180 s a `cat` used to print a complete
	// working subscription. Sealed, it prints a base64 blob.
	sealedSub, sealErr := sealState([]byte(sub))
	if sealErr != nil {
		sealedSub = []byte(sub)
	}
	if _, err := f.Write(sealedSub); err != nil {
		_ = f.Close()
		debugf("subscription file write failed")
		return
	}
	if err := f.Close(); err != nil {
		debugf("subscription file close failed")
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		debugf("subscription file rename failed")
		return
	}
	first := s.subFileDeadline.IsZero()
	s.subFileLast = sub
	if !first {
		return
	}
	ttl := s.subFileTTL
	if ttl <= 0 {
		ttl = 180 * time.Second
	}
	s.subFileGen++
	gen := s.subFileGen
	s.subFileDeadline = now.Add(ttl)
	s.subFileTimer = time.AfterFunc(ttl, func() {
		s.expireSubscriptionFile(gen)
	})
}

func (s *runtimeState) expireSubscriptionFileLocked() {
	if s.subFileTimer != nil {
		s.subFileTimer.Stop()
		s.subFileTimer = nil
	}
	path := s.subFilePath
	s.subFileExpired = true
	s.subFileLast = ""
	s.subFileDeadline = time.Time{}
	s.subFileGen++
	if path != "" {
		_ = os.Remove(path)
		removeSubFileDir(path)
	}
}

// removeSubFileDir removes the subscription file's directory when it is
// empty. The file lives for 180 s and then deletes itself, but the empty
// .tmp/ directory used to stay behind -- a directory a static site would
// never have, sitting next to the server file. Remove on a directory only
// succeeds when it is empty, so a concurrent publish is not disturbed.
func removeSubFileDir(path string) {
	if path == "" {
		return
	}
	_ = os.Remove(filepath.Dir(path))
}

func (s *runtimeState) expireSubscriptionFile(gen uint64) {
	s.subFileMu.Lock()
	defer s.subFileMu.Unlock()
	if gen != s.subFileGen {
		return
	}
	s.expireSubscriptionFileLocked()
}

// reapSubscriptionFile is a safety net for the timer. It uses the fixed
// deadline, not mtime, so a content rewrite cannot extend the TTL.
func (s *runtimeState) reapSubscriptionFile() {
	s.subFileMu.Lock()
	defer s.subFileMu.Unlock()
	path := s.subFilePath
	if path == "" || s.subFileExpired {
		return
	}
	if s.subFileDeadline.IsZero() {
		_ = os.Remove(path)
		removeSubFileDir(path)
		return
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			s.subFileExpired = true
			s.subFileLast = ""
			s.subFileDeadline = time.Time{}
			if s.subFileTimer != nil {
				s.subFileTimer.Stop()
				s.subFileTimer = nil
			}
		}
		return
	}
	if time.Now().Before(s.subFileDeadline) {
		return
	}
	s.expireSubscriptionFileLocked()
}

func (s *runtimeState) subscriptionFileReaper(stop <-chan struct{}) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			s.reapSubscriptionFile()
		}
	}
}

func (s *runtimeState) stopSubscriptionFile() {
	s.subFileMu.Lock()
	if s.subFileTimer != nil {
		s.subFileTimer.Stop()
		s.subFileTimer = nil
	}
	path := s.subFilePath
	s.subFilePath = ""
	s.subFileLast = ""
	s.subFileExpired = false
	s.subFileDeadline = time.Time{}
	s.subFileGen++
	s.subFileMu.Unlock()
	if path != "" {
		_ = os.Remove(path)
		removeSubFileDir(path)
	}
}

// ============================================================================
// Single-Port TCP Multiplexer & Disguised HTTP Frontend
// ============================================================================

func isTLSClientHello(buf []byte) bool {
	if len(buf) < 6 {
		return false
	}
	// buf[0] is the handshake content type.
	if buf[0] != 0x16 || buf[1] != 0x03 {
		return false
	}
	// buf[2] is the *record* layer version, and every client that speaks TLS
	// 1.2 or 1.3 sends 0x03 0x01 there: the record layer has been pinned at
	// 1.0 since RFC 5246 so that middleboxes keep working. 0x03 0x03 is what
	// an actual TLS 1.2 implementation may also send, and both are real.
	//
	// Anything else is not a client:
	//   0x00  SSLv3   -- no live client has offered it since POODLE, and
	//                    `openssl s_client -ssl3` / sslscan are the things
	//                    that still do;
	//   0x02  TLS 1.1 -- same story, removed from every current stack;
	//   >=0x04       -- no such record version exists.
	//
	// The previous check was `buf[2] > 0x04`, which accepted 0x00 and 0x02
	// and therefore answered an SSLv3 probe with the static site -- a
	// scanner signature, because a real nginx serving a static site answers
	// it with a 400 from the HTTP parser instead.
	if buf[2] != 0x01 && buf[2] != 0x03 {
		return false
	}
	recLen := (int(buf[3]) << 8) | int(buf[4])
	if recLen < 1 || recLen > 17408 || buf[5] != 0x01 {
		return false
	}
	// When the handshake header is available, its declared length must fit in
	// the record. A probe that starts like a ClientHello and then contradicts
	// is itself not a client, and routing it to the transport is wasted work.
	if len(buf) >= 9 {
		hsLen := (int(buf[6]) << 16) | (int(buf[7]) << 8) | int(buf[8])
		if hsLen < 34 || hsLen > recLen-4 {
			return false
		}
	}
	return true
}

func (s *runtimeState) handleTCPConn(cs net.Conn) {
	defer cs.Close()
	if tc, ok := cs.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	// 60 seconds, nginx's client_header_timeout default. The old 20 seconds
	// was a tell: an idle connection to real nginx lives 60.1s, this one
	// died at 20.0s. Holding an idle socket three times longer costs one
	// goroutine per connection, and the per-IP connection ceiling bounds
	// how many that can be.
	_ = cs.SetReadDeadline(time.Now().Add(60 * time.Second))
	head := make([]byte, 6)
	n, err := io.ReadFull(cs, head)
	_ = cs.SetReadDeadline(time.Time{})
	if err != nil || n == 0 {
		return
	}
	firstBytes := head[:n]

	// A TLS handshake goes to the transport inbound; everything else is the site,
	// served on this very connection. The old code dialled a loopback
	// http.Server, which cost an extra TCP connection, two sockets and two
	// goroutines per request -- and inherited net/http's header ordering.
	if !isTLSClientHello(firstBytes) {
		// The rate limit is applied here, and only here.
		//
		// The multiplexer cannot tell a TLS client from an HTTP one until it has
		// read these bytes, and shedding a TLS connection with an HTTP 503
		// corrupts the handshake. A real proxy client opening a dozen
		// connections is therefore never affected; a scanner walking a wordlist
		// over plain HTTP is, which is the shape nginx's limit_req produces.
		//
		// No Retry-After: nginx's limit_req 503 carries none, and the header
		// is what gave the rate limit away. Connection stays close -- this
		// branch ends the connection after the sniff, so advertising
		// keep-alive and then EOFing would be a worse tell than closing
		// honestly.
		if !s.limiter.allow(clientKey(cs)) {
			_ = cs.SetWriteDeadline(time.Now().Add(2 * time.Second))
			body := nginxErrorPage(503)
			_, _ = cs.Write([]byte("HTTP/1.1 503 Service Temporarily Unavailable\r\n" +
				"Server: " + frontendToken + "\r\nDate: " + httpDate(time.Now()) + "\r\n" +
				"Content-Type: text/html\r\n" +
				"Content-Length: " + strconv.Itoa(len(body)) + "\r\n" +
				"Connection: close\r\n\r\n" + string(body)))
			// CloseWrite, not Close: the response is already in the socket
			// buffer, and closing the read side immediately after a write is
			// what turns the peer's read into ECONNRESET instead of the 503
			// this branch just sent. The deferred Close still runs.
			if tc, ok := cs.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			return
		}
		s.serveFrontend(cs, firstBytes)
		return
	}
	targetPort := s.inRealPort

	ts, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), 8*time.Second)
	if err != nil {
		return
	}
	defer ts.Close()

	if tc, ok := ts.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	if _, err := ts.Write(firstBytes); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(ts, cs)
		if tc, ok := ts.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(cs, ts)
		if tc, ok := cs.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

// listenMultiplexer binds synchronously so service_start can report a failure.
// The old code called net.Listen inside a goroutine and returned on error, so
// service_start reported success while nothing was listening.
func (s *runtimeState) listenMultiplexer() error {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", s.port))
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.tcpLn = ln
	s.mu.Unlock()
	go s.serveMultiplexer(ln)
	return nil
}

func (s *runtimeState) serveMultiplexer(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.stopChan():
				return
			default:
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}
		if !s.admitConn(conn) {
			continue
		}
		go func(c net.Conn) {
			defer s.releaseConn(clientKey(c))
			s.handleTCPConn(c)
		}(conn)
	}
}

const defaultIndexHTML = `<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="description" content="Kestrel Studio — Independent digital design, typography, and frontend engineering.">
  <title>Kestrel — Digital Design &amp; Systems</title>
  <link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='8' fill='%23141517'/><path d='M10 10h4v12h-4zM16 16l6-6v4.5L18.5 18 22 21.5V26l-6-6z' fill='%23F7F7F5'/></svg>">
  <style>
    :root { --bg:#F6F5F1; --surface:#FFFFFF; --surface-alt:#EFECE6; --text:#16171A; --text-muted:#646872; --border:rgba(22,23,26,0.09); --border-strong:rgba(22,23,26,0.18); --accent:#2457F5; --glass:rgba(246,245,241,0.78); --shadow:0 12px 32px -12px rgba(22,23,26,0.08); --radius:14px; --font-sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; --font-serif:Georgia,"Times New Roman",serif; --font-mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; --transition:0.28s cubic-bezier(0.22,1,0.36,1); }
    [data-theme="dark"] { --bg:#0E0F12; --surface:#15171C; --surface-alt:#1C1F26; --text:#F2F3F5; --text-muted:#8E94A0; --border:rgba(255,255,255,0.08); --border-strong:rgba(255,255,255,0.16); --accent:#5C85FF; --glass:rgba(14,15,18,0.78); --shadow:0 16px 40px -12px rgba(0,0,0,0.45); }
    *{box-sizing:border-box;margin:0;padding:0} html{scroll-behavior:smooth;-webkit-font-smoothing:antialiased}
    body{background-color:var(--bg);color:var(--text);font-family:var(--font-sans);line-height:1.6;transition:background-color var(--transition),color var(--transition)}
    a{color:inherit;text-decoration:none} button{font:inherit;color:inherit;background:none;border:none;cursor:pointer}
    .container{width:100%;max-width:1080px;margin:0 auto;padding:0 24px}
    header{position:sticky;top:0;z-index:50;background:var(--glass);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);border-bottom:1px solid var(--border)}
    .nav-inner{height:68px;display:flex;align-items:center;justify-content:space-between}
    .brand{display:inline-flex;align-items:center;gap:10px;font-weight:600;font-size:15px;letter-spacing:-0.02em}
    .brand-mark{width:24px;height:24px;border-radius:6px;background:var(--text);color:var(--bg);display:grid;place-items:center;transition:transform var(--transition)}
    .brand:hover .brand-mark{transform:rotate(-6deg)}
    .nav-links{display:flex;align-items:center;gap:28px;font-size:14px;color:var(--text-muted)}
    .nav-links a:hover{color:var(--text)} .nav-actions{display:flex;align-items:center;gap:10px}
    .icon-btn{width:36px;height:36px;border-radius:50%;border:1px solid var(--border);display:grid;place-items:center;color:var(--text-muted);transition:all 0.2s ease}
    .icon-btn:hover{color:var(--text);border-color:var(--border-strong);background:var(--surface)}
    .btn-primary{display:inline-flex;align-items:center;gap:8px;padding:9px 18px;border-radius:999px;background:var(--text);color:var(--bg);font-size:13.5px;font-weight:500}
    .btn-secondary{display:inline-flex;align-items:center;gap:8px;padding:9px 18px;border-radius:999px;border:1px solid var(--border-strong);background:var(--surface);color:var(--text);font-size:13.5px;font-weight:500}
    .hero{padding:96px 0 80px}
    .status-pill{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;border:1px solid var(--border);background:var(--surface);font-family:var(--font-mono);font-size:12px;color:var(--text-muted);margin-bottom:28px}
    .status-dot{width:7px;height:7px;border-radius:50%;background:#22C55E;box-shadow:0 0 0 3px rgba(34,197,94,0.18)}
    .hero h1{font-size:clamp(38px,6vw,64px);font-weight:600;letter-spacing:-0.035em;line-height:1.08;max-width:820px;margin-bottom:24px}
    .hero h1 em{font-family:var(--font-serif);font-weight:400;font-style:italic;color:var(--accent)}
    .hero-sub{font-size:clamp(16px,2vw,19px);color:var(--text-muted);max-width:600px;margin-bottom:36px;line-height:1.65}
    .hero-actions{display:flex;flex-wrap:wrap;align-items:center;gap:14px}
    section{padding:72px 0;border-top:1px solid var(--border)}
    .section-head{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;margin-bottom:40px}
    .section-label{font-family:var(--font-mono);font-size:12px;text-transform:uppercase;letter-spacing:0.08em;color:var(--text-muted);margin-bottom:8px}
    .section-title{font-size:clamp(24px,3vw,32px);font-weight:600;letter-spacing:-0.025em}
    .grid-2{display:grid;grid-template-columns:repeat(2,1fr);gap:24px}
    .project-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);overflow:hidden;cursor:pointer;transition:transform var(--transition),box-shadow var(--transition);display:flex;flex-direction:column}
    .project-card:hover{transform:translateY(-4px);box-shadow:var(--shadow);border-color:var(--border-strong)}
    .card-visual{aspect-ratio:16/10;background:var(--surface-alt);border-bottom:1px solid var(--border);display:grid;place-items:center}
    .card-visual svg{width:100%;height:100%}
    .card-body{padding:22px 24px 24px;flex:1;display:flex;flex-direction:column;justify-content:space-between;gap:14px}
    .card-meta{display:flex;align-items:center;justify-content:space-between;font-family:var(--font-mono);font-size:12px;color:var(--text-muted)}
    .card-title{font-size:19px;font-weight:600;letter-spacing:-0.02em;margin-bottom:6px}
    .card-desc{font-size:14.5px;color:var(--text-muted);line-height:1.55}
    .tag-row{display:flex;flex-wrap:wrap;gap:8px}
    .tag{font-size:12px;padding:4px 10px;border-radius:6px;background:var(--surface-alt);color:var(--text-muted)}
    .journal-list{border-top:1px solid var(--border)}
    .journal-item{display:grid;grid-template-columns:120px 1fr auto;align-items:baseline;gap:24px;padding:24px 12px;border-bottom:1px solid var(--border);cursor:pointer;border-radius:8px}
    .journal-item:hover{background:var(--surface);padding-left:18px}
    .journal-date,.journal-read{font-family:var(--font-mono);font-size:12px;color:var(--text-muted)}
    .journal-title{font-size:17px;font-weight:500}
    .about-grid{display:grid;grid-template-columns:1.2fr 1fr;gap:48px}
    .about-lead{font-size:20px;line-height:1.6;margin-bottom:20px}
    .about-text{color:var(--text-muted);font-size:15px;line-height:1.75}
    .spec-list{border-top:1px solid var(--border)}
    .spec-row{display:flex;justify-content:space-between;padding:15px 0;border-bottom:1px solid var(--border);font-size:14px}
    .spec-key{color:var(--text-muted)} .spec-val{font-weight:500}
    footer{border-top:1px solid var(--border);padding:40px 0 56px;font-size:13.5px;color:var(--text-muted)}
    .footer-inner{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:16px}
    .footer-links{display:flex;gap:20px}
    .modal-backdrop{position:fixed;inset:0;z-index:100;background:rgba(10,11,14,0.56);backdrop-filter:blur(6px);display:flex;align-items:center;justify-content:center;padding:20px;opacity:0;pointer-events:none;transition:opacity 0.24s ease}
    .modal-backdrop.open{opacity:1;pointer-events:auto}
    .modal-box{width:100%;max-width:620px;max-height:85vh;overflow-y:auto;background:var(--surface);border:1px solid var(--border-strong);border-radius:18px;padding:32px}
    .modal-top{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-bottom:20px}
    .modal-kicker{font-family:var(--font-mono);font-size:12px;color:var(--accent);margin-bottom:6px}
    .modal-title{font-size:24px;font-weight:600}
    .modal-content p{color:var(--text-muted);font-size:15px;line-height:1.75;margin-bottom:16px}
    .toast{position:fixed;bottom:28px;left:50%;transform:translateX(-50%) translateY(16px);background:var(--text);color:var(--bg);padding:10px 18px;border-radius:999px;font-size:13.5px;opacity:0;pointer-events:none;transition:all 0.25s ease;z-index:200}
    .toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
    @media(max-width:768px){.nav-links{display:none}.hero{padding:64px 0 56px}.grid-2,.about-grid{grid-template-columns:1fr}.journal-item{grid-template-columns:1fr;gap:6px}}
  </style>
</head>
<body>
  <header><div class="container nav-inner">
    <a href="#" class="brand"><span class="brand-mark"><svg width="14" height="14" viewBox="0 0 16 16" fill="none"><rect x="2" y="2" width="3.5" height="12" fill="currentColor"/><path d="M7.5 8L13.5 2H10L5.5 6.8V9.2L10 14H13.5L7.5 8Z" fill="currentColor"/></svg></span><span>Kestrel Studio</span></a>
    <nav class="nav-links"><a href="#work">Selected Work</a><a href="#journal">Journal</a><a href="#about">Practice</a></nav>
    <div class="nav-actions">
      <button class="icon-btn" id="themeToggle" aria-label="Toggle theme"><svg id="themeIcon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg></button>
      <button class="btn-primary" id="contactBtn">Get in touch</button>
    </div>
  </div></header>
  <main>
    <section class="hero" style="border-top:none;"><div class="container">
      <div class="status-pill"><span class="status-dot"></span><span>ZURICH / UTC+1 &middot; <span id="liveClock">--:--</span></span></div>
      <h1>Designing <em>quiet</em> software and enduring digital systems.</h1>
      <p class="hero-sub">Kestrel is an independent design and engineering practice. We partner with research teams and technical founders to craft resilient interfaces, typography systems, and web tools.</p>
      <div class="hero-actions"><a href="#work" class="btn-primary">Explore archive</a><button class="btn-secondary" id="copyEmailBtn">hello@kestrel.studio</button></div>
    </div></section>
    <section id="work"><div class="container">
      <div class="section-head"><div><div class="section-label">01 / Selected Work</div><h2 class="section-title">Recent Systems &amp; Interfaces</h2></div></div>
      <div class="grid-2">
        <article class="project-card" data-modal="p1"><div class="card-visual"><svg viewBox="0 0 480 300" fill="none"><rect width="480" height="300" fill="#EAECEF"/><rect x="88" y="62" width="304" height="176" rx="12" fill="#FFFFFF" stroke="#D5D9E0"/><path d="M110 206 C155 152, 200 184, 245 148 C290 112, 325 162, 368 124" stroke="#2457F5" stroke-width="3" stroke-linecap="round"/></svg></div><div class="card-body"><div><div class="card-meta"><span>TELEMETRY</span><span>2026</span></div><h3 class="card-title">Helios Observatory</h3><p class="card-desc">High-density atmospheric data workbench built for real-time field analysis.</p></div><div class="tag-row"><span class="tag">Design System</span><span class="tag">Canvas</span></div></div></article>
        <article class="project-card" data-modal="p2"><div class="card-visual"><svg viewBox="0 0 480 300" fill="none"><rect width="480" height="300" fill="#17191E"/><circle cx="240" cy="150" r="96" stroke="#2D323E"/><circle cx="240" cy="150" r="32" fill="#2457F5" fill-opacity="0.22" stroke="#5C85FF"/></svg></div><div class="card-body"><div><div class="card-meta"><span>FOUNDRY</span><span>2025</span></div><h3 class="card-title">Nordic Mono Specimen</h3><p class="card-desc">Interactive variable-font testing environment for technical publications.</p></div><div class="tag-row"><span class="tag">Typography</span><span class="tag">Architecture</span></div></div></article>
      </div>
    </div></section>
    <section id="journal"><div class="container">
      <div class="section-head"><div><div class="section-label">02 / Journal</div><h2 class="section-title">Notes &amp; Technical Essays</h2></div></div>
      <div class="journal-list">
        <div class="journal-item" data-modal="e1"><span class="journal-date">2026-10-14</span><span class="journal-title">Against bloat: why resilient web tools need fewer dependencies</span><span class="journal-read">4 min read &rarr;</span></div>
        <div class="journal-item" data-modal="e2"><span class="journal-date">2026-07-29</span><span class="journal-title">Optical alignment and tabular numerals in high-frequency dashboards</span><span class="journal-read">6 min read &rarr;</span></div>
      </div>
    </div></section>
    <section id="about"><div class="container">
      <div class="section-head"><div><div class="section-label">03 / Practice</div><h2 class="section-title">Small by Design</h2></div></div>
      <div class="about-grid">
        <div><p class="about-lead">We believe clarity is an engineering discipline. Good software stays out of the way and remains legible years after launch.</p><p class="about-text">Founded in 2022, Kestrel collaborates directly with small product teams across Europe and Asia.</p></div>
        <div class="spec-list">
          <div class="spec-row"><span class="spec-key">Disciplines</span><span class="spec-val">Interface, Systems</span></div>
          <div class="spec-row"><span class="spec-key">Location</span><span class="spec-val">Zurich, Switzerland</span></div>
          <div class="spec-row"><span class="spec-key">Contact</span><span class="spec-val">hello@kestrel.studio</span></div>
        </div>
      </div>
    </div></section>
  </main>
  <footer><div class="container footer-inner"><span>&copy; <span id="year">2026</span> Kestrel Studio GmbH.</span><div class="footer-links"><a href="#work">Work</a><a href="#journal">Journal</a><button id="footerContactBtn">Contact</button></div></div></footer>
  <div class="modal-backdrop" id="modalBackdrop"><div class="modal-box"><div class="modal-top"><div><div class="modal-kicker" id="modalKicker">ARCHIVE</div><h3 class="modal-title" id="modalTitle">Title</h3></div><button class="icon-btn" id="modalClose">&times;</button></div><div class="modal-content" id="modalContent"></div></div></div>
  <div class="toast" id="toast">Copied</div>
  <script>
    (function(){
      const root=document.documentElement,toast=document.getElementById('toast'),clock=document.getElementById('liveClock');
      function tick(){const d=new Date(),z=new Date(d.getTime()+d.getTimezoneOffset()*60000+3600000);clock.textContent=String(z.getHours()).padStart(2,'0')+':'+String(z.getMinutes()).padStart(2,'0');}
      tick();setInterval(tick,15000);
      document.getElementById('themeToggle').addEventListener('click',()=>{root.setAttribute('data-theme',root.getAttribute('data-theme')==='dark'?'light':'dark');});
      document.getElementById('copyEmailBtn').addEventListener('click',()=>{if(navigator.clipboard)navigator.clipboard.writeText('hello@kestrel.studio');toast.textContent='Copied: hello@kestrel.studio';toast.classList.add('show');setTimeout(()=>toast.classList.remove('show'),2000);});
      const db={p1:{k:'CASE STUDY',t:'Helios Observatory',b:'Browser-based workstation capable of plotting multi-channel environmental telemetry at 60fps.'},p2:{k:'CASE STUDY',t:'Nordic Mono Specimen',b:'Interactive specimen demonstrating optical sizing and tabular alignment across variable axes.'},e1:{k:'JOURNAL',t:'Against bloat',b:'By leaning on native CSS and lightweight inline SVGs, software becomes faster and trivial to archive.'},e2:{k:'JOURNAL',t:'Tabular numerals',b:'Enabling tabular numerals stabilizes columns so numeric metrics read cleanly at a glance.'},c:{k:'INQUIRIES',t:'Start a conversation',b:'Direct email: hello@kestrel.studio — We typically respond within two business days.'}};
      const bd=document.getElementById('modalBackdrop');
      function openM(k){const x=db[k];if(!x)return;document.getElementById('modalKicker').textContent=x.k;document.getElementById('modalTitle').textContent=x.t;document.getElementById('modalContent').innerHTML='<p>'+x.b+'</p>';bd.classList.add('open');}
      document.querySelectorAll('[data-modal]').forEach(e=>e.addEventListener('click',()=>openM(e.getAttribute('data-modal'))));
      document.getElementById('contactBtn').addEventListener('click',()=>openM('c'));
      document.getElementById('footerContactBtn').addEventListener('click',()=>openM('c'));
      document.getElementById('modalClose').addEventListener('click',()=>bd.classList.remove('open'));
      bd.addEventListener('click',e=>{if(e.target===bd)bd.classList.remove('open');});
    })();
  </script>
</body>
</html>`

// ============================================================================
// C ABI Exports (Single-Process, Zero Child Processes, Zero Disk Binaries)
// ============================================================================

// rt0 boots the runtime. It returns nil on success; on failure it returns a
// heap-allocated C string (C.CString) describing the error -- never a small
// integer or any other non-pointer value. Every return below follows this
// contract: a caller that reads the result as a string always finds a
// readable NUL-terminated error message. (pack-test §5 once reported a
// "small integer" here, but the value was a harness artifact: the probe
// declared the function as returning int, so a 64-bit heap pointer was
// printed truncated to 32 bits. The pointer itself was a legal C string;
// see phase2/abi_boot.py, mode "trunc", for the reproduction.)
//
//export rt0
func rt0(profile *C.char) *C.char {
	// Apply the container's cgroup quota to the runtime before anything
	// allocates. On a Pterodactyl server this is the difference between
	// "works on 256 MB" and "OOM-killed with no log at all".
	tuneRuntime()
	// Snapshot the environment, drop crash reporting and core dumps, and blank
	// argv before any config is read: everything below works from the
	// snapshot, so the process table and /proc no longer describe this service.
	stealthBoot()

	limit := 256
	if v := strings.TrimSpace(app.getEnv("CONN_LIMIT", "")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}

	app.mu.Lock()
	if app.running {
		app.mu.Unlock()
		return nil
	}
	app.running = true
	app.stopCh = make(chan struct{})
	if app.connSem == nil {
		// Sized for a small container rather than a large host: each accepted
		// socket costs a goroutine plus two 4 KiB buffers, so 512 is already
		// ~8 MB of buffers on a 256-512 MB panel allocation. Operators on bigger
		// boxes can raise it with CONN_LIMIT.
		app.connSem = make(chan struct{}, limit)
	}
	if app.limiter == nil {
		app.limiter = newRateLimiter()
	}
	app.mu.Unlock()

	// Outside the lock above: resolveBaseDir goes through getEnv, which
	// takes the read lock itself, and calling it while the write lock is
	// held would deadlock. Nothing between the unlock and here reads
	// baseDir, so the order is unchanged.
	app.baseDir = app.resolveBaseDir()

	var pStr string
	if profile != nil {
		pStr = C.GoString(profile)
	}

	app.loadProfileAndEnvFile(pStr)
	// initConfig can fail (no free port for the internal listeners): abort
	// the start the same way a certificate failure aborts it, instead of
	// running with a port that was never actually free.
	if err := app.initConfig(); err != nil {
		app.abortStart()
		return C.CString(err.Error())
	}
	// The access log needs the runtime directory, which only exists once
	// initConfig has run: creating it above, before initConfig, saw an empty
	// runtimeDir and never created anything at all. The file itself is still
	// opened lazily, on the first request -- this only creates the struct.
	app.mu.Lock()
	if app.accessLog == nil && app.runtimeDir != "" {
		app.accessLog = newAccessLog(app.runtimeDir)
	}
	app.mu.Unlock()
	// The environment block is scrubbed by the loader once jpeg_CreateDecompress() returns
	// (guard.c gd_scrub_env): at that point every value has been read into
	// envOverrides, so blanking the tokens cannot take a setting with it.
	if err := app.ensureKeysAndCerts(); err != nil {
		app.abortStart()
		return C.CString(err.Error())
	}

	// Link state.
	//
	// The companion is started by the host before this runs; all this side does
	// is record what its published address implies, so the node list knows
	// whether a relayed entry can be advertised. An empty address means the
	// list carries the direct entries only.
	tunnelMode := ""
	if !app.disableArgo {
		switch {
		case strings.TrimSpace(app.argoAuth) != "":
			tunnelMode = "fixed"
		case strings.TrimSpace(app.argoDomain) != "":
			tunnelMode = "quick"
		}
	}

	if err := app.startEmbeddedEngine(); err != nil {
		app.abortStart()
		return C.CString(err.Error())
	}

	// Recorded after the engine is up, not before.
	//
	// abortStart() clears the link state on a failed start, and it used to run
	// after this block was already written -- so a start that failed once and
	// succeeded on retry came up with link_up false and advertised no relay
	// entry, even though the address was right there in the environment.
	//
	// The failure reason comes from the host, which is the only side that can
	// see it. Five things produce a two-node subscription and the service is
	// healthy in all five: the download was blocked, the file would not open,
	// the connector refused to start, it started but never reported an address,
	// or the deployment turned it off. Without the reason they are
	// indistinguishable from outside, which is the state this field ends.
	//
	// Read through linkFailure(), not getEnv directly: this is the last
	// direct LINK_FAIL read, and the launcher may have written the reason
	// through libc setenv after dlopen (see linkFailure). A getEnv read
	// here would see the boot snapshot instead -- e.g. warming from before
	// the connector died -- and advertise a dead node until the first
	// refresh corrected it. linkFailure() also normalises the value, so
	// tunnelErr below holds the same lower-case reason the refresh path
	// already stores.
	hostReason := app.linkFailure()
	app.mu.Lock()
	app.tunnelMode = tunnelMode
	// 一个"连接器没在跑"的原因，即使配了固定域名也要压掉隧道节点。
	// 启动器会多报一个宿主侧的原因（cpu：模块在这台机器上跑不起来），
	// 照样公布的话，客户端拿到的节点握手永远到不了任何地方。
	app.tunnelUp = tunnelMode != "" && strings.TrimSpace(app.argoDomain) != "" &&
		!hardLinkFailure(hostReason)
	if app.tunnelUp {
		app.tunnelHost = strings.TrimSpace(app.argoDomain)
		app.tunnelErr = ""
	} else if tunnelMode == "fixed" {
		// A named link with no address registers but there is no
		// hostname to advertise; say so instead of looking healthy.
		app.tunnelErr = "nodomain"
	} else if hostReason != "" {
		app.tunnelErr = hostReason
	} else if app.disableArgo {
		app.tunnelErr = "off"
	} else {
		app.tunnelErr = "absent"
	}
	app.mu.Unlock()

	if app.realStand {
		// The transport owns its own port, so the site owns the public one.
		if err := app.listenFrontend(fmt.Sprintf(":%d", app.port)); err != nil {
			app.abortStart()
			return C.CString(fmt.Sprintf("listen on :%d: %v", app.port, err))
		}
	} else {
		// One port, one listener: the multiplexer serves both protocols and
		// hands plain HTTP to the frontend in place.
		if err := app.listenMultiplexer(); err != nil {
			app.abortStart()
			return C.CString(fmt.Sprintf("listen on :%d: %v", app.port, err))
		}
	}

	stopCh := app.stopChan()
	if app.subFilePath != "" {
		go app.subscriptionFileReaper(stopCh)
	}
	// Two ways to be ready, not one: with a link configured, wait for the relayed
	// entry; with the link turned off, the deployment is ready the moment it is
	// listening, because there is never going to be an address to wait for.
	//
	// Started as soon as the runtime is up, not when the link comes up. Without
	// it the loop was never started and tg_sent stayed false forever, with
	// tg_ready already true -- the credentials were fine, nothing was asking
	// them to send.
	app.startTelegramNotify()
	go func() {
		// Address first: the subscription cannot be built without it. An
		// outbound-UDP probe used to run here and could block for up to ten
		// seconds on a host that filters UDP; its answer was never read (the
		// hysteria2 entry is advertised either way), so it is gone.
		ip := app.detectPublicIP()
		app.mu.Lock()
		app.serverIP = ip
		app.mu.Unlock()
		app.refreshSubscription()

		// The first few minutes are watched closely, then the interval settles.
		//
		// A connector that was not ready when the runtime started publishes its
		// address a few seconds later, and until then the subscription is
		// missing its relayed entry. Ten minutes of that is ten minutes of a
		// deployment that looks broken, so the early ticks are short. Once the
		// link is up -- or has had long enough that it is not coming -- polling
		// that hard is just noise.
		const (
			warmTicks    = 30
			warmInterval = 10 * time.Second
			idleInterval = 10 * time.Minute
		)
		interval := warmInterval
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		ticks := 0
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				newIP := app.detectPublicIP()
				app.mu.Lock()
				if newIP != "" && newIP != "127.0.0.1" {
					app.serverIP = newIP
				}
				settled := app.tunnelUp || app.disableArgo
				app.mu.Unlock()
				app.refreshSubscription()

				ticks++
				if (settled || ticks >= warmTicks) && interval != idleInterval {
					interval = idleInterval
					ticker.Reset(interval)
				}
			}
		}
	}()

	// Production startup output: a plain service announcing its listen address.
	logf("INFO", "Listening at: http://0.0.0.0:%d (%d)", app.port, os.Getpid())
	logf("INFO", "Booting worker with pid: %d", os.Getpid())
	debugf("mode=%s", tunnelMode)
	return nil
}

//export rt1
func rt1() C.int {
	app.mu.Lock()
	if !app.running {
		app.mu.Unlock()
		return 0
	}
	app.running = false
	if app.stopCh != nil {
		close(app.stopCh)
		app.stopCh = nil
	}
	ln := app.tcpLn
	bx := app.boxInst
	app.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	if bx != nil {
		_ = bx.Close()
	}
	// The companion is owned by the launcher, which calls cf_stop() on its
	// own shutdown path. Clearing the state here is all this side should do:
	// stopping a module we never started would be acting on someone else's
	// resource, and the launcher may still be running.
	app.mu.Lock()
	app.tunnelUp = false
	app.tunnelHost = ""
	app.mu.Unlock()
	app.stopSubscriptionFile()
	return 0
}

//export rt2
func rt2() *C.char {
	out, _ := json.Marshal(app.diagMap())
	return C.CString(string(out))
}

// diagMap builds the diagnostics object rt2 returns. Split out of rt2 so
// the contents are unit-testable without going through the C export.
func (s *runtimeState) diagMap() map[string]interface{} {
	// Read the two late-bound switches before taking the state lock: getEnv
	// takes it as well, and a nested read lock can stall behind a writer.
	subTokenSet := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", "")) != ""
	tgReady := s.tgNotifyEnabled()

	s.mu.RLock()
	defer s.mu.RUnlock()
	// There is no child process to report a pid for: the companion is a module
	// in the host's address space. The field stays at 0 so an older consumer
	// reading it does not see it vanish.
	const pid = 0
	s.subFileMu.Lock()
	subFileEnabled := s.subFilePath != ""
	subFileTTL := int(s.subFileTTL.Seconds())
	subFilePresent := false
	subFileAge := 0
	if subFileEnabled {
		if info, err := os.Stat(s.subFilePath); err == nil {
			subFilePresent = true
			subFileAge = int(time.Since(info.ModTime()).Seconds())
		}
	}
	s.subFileMu.Unlock()
	host := maskHost(s.tunnelHost)
	// Two sets of keys, same values.
	//
	// The first set is what a new reader should use. A field named after a
	// provider says what the service is just as plainly as an environment
	// variable would, and this object gets printed by whoever is debugging a
	// deployment.
	//
	// The second set is the same information under names the offline selftest,
	// the preflight report and the workflow already read. Renaming them outright
	// would break those for no gain: they cost a few bytes and say nothing a
	// reader of this object does not already have in front of them.
	//
	// uuid and short_id are live credentials -- the VLESS uuid and the HY2
	// password are the same string, and the short id is part of the REALITY
	// handshake -- and they are here for one consumer only:
	// tools/check_disk_secrets.py reads them from this object so it can
	// verify neither appears in cleartext on disk, and without them its two
	// checks silently skip. No launcher code calls rt2 at all, and no tool
	// prints this object wholesale; anyone who adds a consumer that does
	// must redact these two fields first.
	return map[string]interface{}{
		"running":  s.running,
		"port":     s.port,
		"api_path": s.subPath,
		"uuid":     s.uuid,
		"short_id": s.shortID,

		// Neutral names.
		"token_set":       subTokenSet,
		"notify_ready":    tgReady,
		"notify_sent":     s.tgSent,
		"uplink_err":      s.tunnelErr,
		"uplink_mode":     s.tunnelMode,
		"uplink_up":       s.tunnelUp,
		"uplink_host":     host,
		"uplink_pid":      pid,
		"export_enabled":  subFileEnabled,
		"export_ttl":      subFileTTL,
		"export_present":  subFilePresent,
		"export_age":      subFileAge,
		"edge_protocol":   s.argoProto,
		"edge_configured": s.argoAuth != "",
		// Where a relayed handshake lands inside this process. Useful when a
		// deployment has a relayed entry that connects but carries nothing:
		// the connector forwards to the public port, which must hand /ws here.
		"uplink_origin_port": s.argoPort,

		// Older spellings, kept for the tooling that already reads them.
		"sub_path":         s.subPath,
		"sub_token_set":    subTokenSet,
		"tg_ready":         tgReady,
		"tg_sent":          s.tgSent,
		"tunnel_err":       s.tunnelErr,
		"tunnel_mode":      s.tunnelMode,
		"tunnel_up":        s.tunnelUp,
		"tunnel_host":      host,
		"tunnel_pid":       pid,
		"sub_file_enabled": subFileEnabled,
		"sub_file_ttl":     subFileTTL,
		"sub_file_present": subFilePresent,
		"sub_file_age":     subFileAge,
		"argo_ready":       s.tunnelUp,
		"argo_domain":      host,
		"argo_protocol":    s.argoProto,
		"argo_configured":  s.argoAuth != "",
	}
}

// Byte-exact nginx frontend.
//
// Why this exists at all: net/http emits headers sorted by key and switches to
// chunked transfer when a handler does not set Content-Length. A camouflage site
// that claims `Server: nginx/1.24.0` therefore answers in an order no nginx ever
// produces:
//
//   Go      : Connection, Content-Type, Date, Server, Transfer-Encoding
//   nginx   : Server, Date, Content-Type, Content-Length, Last-Modified,
//             Connection, ETag, Accept-Ranges
//
// `HEAD /` compares the two in one request, and `Transfer-Encoding: chunked` on a
// static file is itself a tell. net/http gives no way to fix either, so the
// camouflage path writes the response itself. Same conclusion the Node build
// reached, where it was measured: header order and the validator set were the
// two checks that flipped from FAIL to PASS.
//
// It also removes a hop. The old path dialled a loopback http.Server for every
// plain request -- one extra TCP connection, two more sockets, two goroutines and
// a pair of user-space copies. The already-peeked connection is served in place.

const (
	frontendToken   = "nginx/1.24.0"
	maxRequestHead  = 16 << 10
	maxRequestsConn = 100
	idleKeepAlive   = 65 * time.Second
	headReadTimeout = 15 * time.Second
	writeTimeout    = 30 * time.Second
)

var (
	errHeadTooLarge = errors.New("request head too large")
	errBadRequest   = errors.New("bad request")
)

// faviconModTime is the fallback mtime for the binary assets below, used
// only when no site identity exists yet (a runtimeState that never ran
// initConfig). In production each asset reports its own time from
// siteIdentity.assetModTime: every asset used to report this one fixed
// instant, and a whole site whose files share a single mtime to the second
// is what a generated site looks like.
// A fixed instant in the past is what a static file checked into a
// repository looks like; time.Now() on every response is what a generated
// one looks like.
var faviconModTime = time.Date(2025, 11, 3, 9, 14, 7, 0, time.UTC)

// ---------------------------------------------------------------------------
// page cache: body + an nginx-shaped validator
// ---------------------------------------------------------------------------

type frontendPage struct {
	mu      sync.RWMutex
	body    []byte
	etag    string
	modTime time.Time
}

// nginxETag reproduces nginx's format for a static file: the first eight hex
// digits of the content's md5, a hyphen, then the file length in hex.
//
//	nginx:  ETag: "5e0b8a1c-247"
//	before: ETag: "home-" + 16 hex digits   <- matches nothing nginx ever emits
func nginxETag(body []byte) string {
	sum := md5.Sum(body)
	return fmt.Sprintf(`"%s-%x"`, hex.EncodeToString(sum[:])[:8], len(body))
}

// site returns the deployment's site identity, computed once.
//
// The seed is the REALITY private key, not the UUID. The UUID is derived
// from the public IP, so anything seeded from it can be recomputed offline
// by a prober who knows the IP -- and the old site seed did exactly that:
// the landing page's salt comment was SHA-256(uuid|reality SNI)[:4], and the
// asset version was SHA-256("site|"+uuid+"|"+sni) mixed with "asset", so
// both could be predicted from the IP and matched against the served pages,
// proving the decoy site and the proxy subscription are the same deployment.
// The private key is minted per deployment and never leaves the machine, so
// no served value is predictable from outside any more. The fallback to the
// UUID is only for a runtimeState that never ran initConfig (unit tests);
// in production the keypair is minted before the site is first rendered.
func (s *runtimeState) siteSecret() string {
	if s.privateKey != "" {
		return s.privateKey
	}
	return s.uuid
}

// site returns the deployment's site identity, computed once.
func (s *runtimeState) site() siteIdentity {
	s.siteOnce.Do(func() {
		s.siteID = newSiteIdentity(s.siteSecret(), s.realitySNI)
	})
	return s.siteID
}

// buildPage renders the landing page and returns its mtime.
//
// The mtime is the site's own "last modified", derived from the identity and
// the deployment anchor -- not the process start and not the container build.
// A static file whose timestamp is the moment the container came up says
// exactly that to anyone who looks, and that is the one thing this page must
// not say.
//
// There is no salt marker in the output any more. The old page carried
// `<!-- <8 hex> -->` before </body>, where the hex was
// SHA-256(uuid|reality SNI)[:4]: a value any prober could recompute from the
// public IP and match against the served page, cryptographically linking the
// decoy site to the proxy identity. It served no function -- no client reads
// it, no cache depends on it -- so it is gone, not replaced.
func (s *runtimeState) buildPage() ([]byte, time.Time) {
	body := defaultIndexHTML
	if s.baseDir != "" {
		if raw, err := os.ReadFile(filepath.Join(s.baseDir, "index.html")); err == nil && len(raw) > 0 {
			body = string(raw)
		}
	}
	return []byte(body), s.site().lastModified(s.site().anchor()).Truncate(time.Second)
}

func (s *runtimeState) page() *frontendPage {
	s.pageOnce.Do(func() {
		body, mt := s.buildPage()
		s.pageCache.body = body
		s.pageCache.etag = nginxETag(body)
		s.pageCache.modTime = mt
	})
	return &s.pageCache
}

// ---------------------------------------------------------------------------
// request parsing
// ---------------------------------------------------------------------------

type requestHead struct {
	method    string
	target    string
	path      string
	query     string
	proto     string
	headers   map[string]string
	keepAlive bool

	// Filled in by writeResponse so the access log records what was actually
	// sent rather than what the router intended. A 304 has no body, a HEAD has
	// no body, and the log line has to agree with the bytes on the wire.
	logStatus int
	logBytes  int

	// Filled in by serveFrontend from the accepted socket: the peer address
	// ("ip:port") the request arrived on. respond needs it for the
	// loopback-only health endpoints; empty means "unknown", which is
	// treated as not loopback.
	remote string
}

// readRequestHead reads one request head and returns both the parsed view and
// the exact bytes it consumed.
//
// The raw bytes matter for one call site: a tunnelled WebSocket handshake has
// to be forwarded to the vmess inbound unchanged, and a reconstructed head is
// not guaranteed to say the same thing (header order, spacing and the
// Sec-WebSocket-Key extension list all travel). Re-reading them is impossible
// once the reader has moved on.
func readRequestHead(br *bufio.Reader) ([]byte, *requestHead, error) {
	// Look at the first bytes before blocking on a line.
	//
	// ReadSlice('\n') blocks until a newline arrives or the read deadline
	// expires. A scanner that sends an SSLv3 record -- or any binary prefix --
	// never sends one and never closes: it waits. Without this peek the
	// connection sat in the 15 s head-read deadline and then closed with
	// nothing written, where nginx answers 400 immediately. Peek returns as
	// soon as one byte is available, so the decision costs nothing.
	if _, err := br.Peek(1); err != nil {
		return nil, nil, err
	}
	if first, _ := br.Peek(1); len(first) == 1 {
		if first[0] < 'A' || first[0] > 'Z' {
			return nil, nil, errBadRequest
		}
	}

	var head []byte
	for {
		line, err := br.ReadSlice('\n')
		head = append(head, line...)
		if len(head) > maxRequestHead {
			return nil, nil, errHeadTooLarge
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			// A peer that sent bytes and then closed without a terminator
			// (a scanner probe, a TLS fragment) is a bad request, not an I/O
			// error. Returning the read error here closed the socket with
			// nothing written, and the probe saw an empty reply -- which is a
			// difference from nginx, whose 400 is one line of output.
			if len(head) > 0 && (err == io.EOF || err == io.ErrUnexpectedEOF) {
				return head, nil, errBadRequest
			}
			return nil, nil, err
		}
		if bytes.HasSuffix(head, []byte("\r\n\r\n")) {
			break
		}
		// A bare-LF head ends the same way: "\n\n" is the LF-only form of
		// the blank line, and nginx accepts it. Without this the loop only
		// ever ended on a CRLF terminator, so an LF-only request sat here
		// until the 15 s head-read deadline and then closed with no
		// response at all. (CRLF requests are unaffected: they still match
		// the check above first.)
		if bytes.HasSuffix(head, []byte("\n\n")) {
			break
		}
		if bytes.Equal(head, []byte("\r\n")) || bytes.Equal(head, []byte("\n")) {
			break
		}
	}
	req, err := parseRequestHead(head)
	if err != nil {
		return head, nil, err
	}
	return head, req, nil
}

func parseRequestHead(raw []byte) (*requestHead, error) {
	// Normalise line endings first: a request may end its lines with CRLF
	// (the norm) or with a bare LF (accepted by nginx, and now by
	// readRequestHead above). Splitting on "\r\n" alone left an LF-only
	// head as one unsplittable line, so the request line never parsed.
	// Normalising changes nothing for CRLF input -- every "\r\n" becomes
	// exactly one "\n" -- and a lone "\r" inside a value is untouched.
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) == 0 {
		return nil, errBadRequest
	}
	parts := strings.SplitN(lines[0], " ", 3)
	if len(parts) != 3 {
		return nil, errBadRequest
	}
	r := &requestHead{
		method:  parts[0],
		target:  parts[1],
		proto:   parts[2],
		headers: make(map[string]string, 12),
	}
	if !strings.HasPrefix(r.proto, "HTTP/1.") {
		return nil, errBadRequest
	}
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			return nil, errBadRequest
		}
		name := strings.ToLower(strings.TrimSpace(line[:idx]))
		val := strings.TrimSpace(line[idx+1:])
		if prev, ok := r.headers[name]; ok {
			// nginx rejects duplicate Host and conflicting Content-Length.
			if name == "host" || name == "content-length" {
				return nil, errBadRequest
			}
			r.headers[name] = prev + ", " + val
			continue
		}
		r.headers[name] = val
	}

	if idx := strings.IndexByte(r.target, '?'); idx >= 0 {
		r.path, r.query = r.target[:idx], r.target[idx+1:]
	} else {
		r.path = r.target
	}

	// nginx answers 400 for a URI with an invalid percent escape; a decoder that
	// throws would surface as 500, which no nginx produces.
	if !validPercentEscapes(r.path) || !validPercentEscapes(r.query) {
		return nil, errBadRequest
	}

	// Connection handling, nginx defaults: 1.1 keeps alive unless told otherwise,
	// 1.0 closes unless told otherwise.
	conn := strings.ToLower(r.headers["connection"])
	if r.proto == "HTTP/1.0" {
		r.keepAlive = strings.Contains(conn, "keep-alive")
	} else {
		r.keepAlive = !strings.Contains(conn, "close")
	}
	return r, nil
}

func validPercentEscapes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
			return false
		}
		i += 2
	}
	return true
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// ---------------------------------------------------------------------------
// response writing, in nginx's order
// ---------------------------------------------------------------------------

type headerPair struct{ name, value string }

func httpDate(t time.Time) string {
	return t.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
}

func reasonPhrase(status int) string {
	switch status {
	case 200:
		return "OK"
	case 206:
		return "Partial Content"
	case 301:
		return "Moved Permanently"
	case 304:
		return "Not Modified"
	case 400:
		return "Bad Request"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 405:
		return "Not Allowed"
	case 408:
		return "Request Time-out"
	case 413:
		return "Request Entity Too Large"
	case 414:
		return "Request-URI Too Large"
	case 416:
		return "Range Not Satisfiable"
	case 429:
		return "Too Many Requests"
	case 431:
		return "Request Header Fields Too Large"
	case 500:
		return "Internal Server Error"
	case 503:
		return "Service Temporarily Unavailable"
	}
	return "Error"
}

// writeResponse emits headers in the order nginx uses for a static file:
// Server, Date, Content-Type, Content-Length, Last-Modified, Connection, ETag,
// Accept-Ranges, then any extras.
func writeResponse(bw *bufio.Writer, req *requestHead, status int, contentType string,
	body []byte, modTime time.Time, etag string, extras []headerPair, keepAlive bool) error {

	headOnly := req != nil && req.method == "HEAD"
	if status == 304 {
		headOnly = true
	}
	// Record what goes on the wire for the access log. body_bytes_sent in
	// nginx's format counts the entity actually written, so a 304 and a HEAD
	// both log 0.
	if req != nil {
		req.logStatus = status
		if headOnly {
			req.logBytes = 0
		} else {
			req.logBytes = len(body)
		}
	}

	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, reasonPhrase(status))
	fmt.Fprintf(&b, "Server: %s\r\n", frontendToken)
	fmt.Fprintf(&b, "Date: %s\r\n", httpDate(time.Now()))
	if contentType != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	}
	// A 304 carries no Content-Length: nginx sends none, and a 304 has no
	// body for the length to describe. (HEAD still carries the length of the
	// body it would have sent.)
	if status != 304 {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	// Last-Modified rides on every answer that names the entity: a 206
	// names the same file the 200 does, and a 304 is the answer to "has it
	// changed since this time", so both carry it.
	if !modTime.IsZero() && (status == 200 || status == 206 || status == 304) {
		fmt.Fprintf(&b, "Last-Modified: %s\r\n", httpDate(modTime))
	}
	if keepAlive {
		b.WriteString("Connection: keep-alive\r\n")
	} else {
		b.WriteString("Connection: close\r\n")
	}
	if etag != "" && (status == 200 || status == 206 || status == 304) {
		fmt.Fprintf(&b, "ETag: %s\r\n", etag)
	}
	if (status == 200 || status == 206) && contentType != "" {
		b.WriteString("Accept-Ranges: bytes\r\n")
	}
	for _, h := range extras {
		fmt.Fprintf(&b, "%s: %s\r\n", h.name, h.value)
	}
	b.WriteString("\r\n")

	if _, err := bw.Write(b.Bytes()); err != nil {
		return err
	}
	if headOnly || len(body) == 0 {
		return bw.Flush()
	}
	if _, err := bw.Write(body); err != nil {
		return err
	}
	return bw.Flush()
}

// byteRange is one satisfiable "bytes=start-end" interval, both ends inclusive.
type byteRange struct {
	start, end int
}

// parseRange parses a Range header the way RFC 7233 §2.1 and the old Python
// server's parse_range do: one "bytes=a-b", "bytes=a-" or "bytes=-n"
// interval. It reports (rng, satisfiable, present):
//
//   - no header, or a malformed one: present=false, serve the whole body.
//     A Range the server cannot parse is ignored, not answered with 416.
//   - more than one interval: present=false, serve the whole body with 200.
//     Multipart/byteranges is not worth emitting for a static site, and the
//     old server made the same choice.
//   - one interval that cannot be satisfied: satisfiable=false, serve 416
//     with Content-Range: bytes */N.
//   - one satisfiable interval: the clamped [start, end].
//
// This is the one Range parser both the core frontend (M1) and the retired
// image service (M14, in Python) follow; the two are the same branch table
// in two languages, not two designs.
func parseRange(header string, size int) (rng byteRange, satisfiable, present bool) {
	if size < 0 {
		return byteRange{}, false, false
	}
	h := strings.TrimSpace(header)
	if h == "" {
		return byteRange{}, false, false
	}
	unit, spec, ok := strings.Cut(h, "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(unit), "bytes") {
		return byteRange{}, false, false
	}
	parts := strings.Split(spec, ",")
	if len(parts) != 1 {
		return byteRange{}, false, false
	}
	s := strings.TrimSpace(parts[0])
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return byteRange{}, false, false
	}
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" && b == "" {
		return byteRange{}, false, false
	}
	// Decimal digits, saturating: a client that sends a number past int64
	// still gets a defined answer (a huge start is unsatisfiable, a huge
	// end clamps to the file) instead of an overflow-driven 200.
	atoi := func(v string) (int, bool) {
		if v == "" {
			return 0, false
		}
		n := 0
		for i := 0; i < len(v); i++ {
			if v[i] < '0' || v[i] > '9' {
				return 0, false
			}
			n = n*10 + int(v[i]-'0')
			if n > 1<<62 {
				n = 1 << 62
			}
		}
		return n, true
	}
	if a == "" {
		// Suffix: the last n bytes.
		n, ok := atoi(b)
		if !ok {
			return byteRange{}, false, false
		}
		if n == 0 || size == 0 {
			return byteRange{}, false, true
		}
		start := size - n
		if start < 0 {
			start = 0
		}
		return byteRange{start, size - 1}, true, true
	}
	start, ok := atoi(a)
	if !ok {
		return byteRange{}, false, false
	}
	if start >= size {
		return byteRange{}, false, true
	}
	if b == "" {
		return byteRange{start, size - 1}, true, true
	}
	end, ok := atoi(b)
	if !ok {
		return byteRange{}, false, false
	}
	if end < start {
		return byteRange{}, false, true
	}
	if end >= size {
		end = size - 1
	}
	return byteRange{start, end}, true, true
}

// serveRangeable answers a GET/HEAD for a static-ish body the way nginx
// does, in one place so the page routes and the asset routes cannot drift:
//
//   - If-None-Match first: a match is a 304. A present-but-not-matching
//     If-None-Match also suppresses If-Modified-Since (RFC 7232 §3.2).
//   - If-Modified-Since at or after the modification time is a 304. The
//     comparison is in whole seconds, as nginx does it: a client whose
//     clock runs ahead of the file still gets the 304, and the "==" the
//     merge note asked for is the special case of it.
//   - One satisfiable Range is a 206 with Content-Range; an unsatisfiable
//     one is a 416 with Content-Range: bytes */N; anything else (no Range,
//     malformed, multi-range) is the whole body with 200.
func serveRangeable(bw *bufio.Writer, req *requestHead, keep bool,
	contentType string, body []byte, modTime time.Time, etag string, extras []headerPair) {
	if matchETag(req.headers["if-none-match"], etag) {
		_ = writeResponse(bw, req, 304, "", nil, modTime, etag, nil, keep)
		return
	}
	if req.headers["if-none-match"] == "" && !modTime.IsZero() {
		if ims, err := time.Parse(http.TimeFormat, req.headers["if-modified-since"]); err == nil {
			if !ims.Before(modTime.Truncate(time.Second)) {
				_ = writeResponse(bw, req, 304, "", nil, modTime, etag, nil, keep)
				return
			}
		}
	}
	rng, satisfiable, present := parseRange(req.headers["range"], len(body))
	if present {
		if !satisfiable {
			_ = writeResponse(bw, req, 416, "text/html", nginxErrorPage(416), time.Time{}, "",
				[]headerPair{{"Content-Range", fmt.Sprintf("bytes */%d", len(body))}}, keep)
			return
		}
		extra := make([]headerPair, 0, len(extras)+1)
		extra = append(extra, extras...)
		extra = append(extra, headerPair{"Content-Range",
			fmt.Sprintf("bytes %d-%d/%d", rng.start, rng.end, len(body))})
		_ = writeResponse(bw, req, 206, contentType, body[rng.start:rng.end+1], modTime, etag, extra, keep)
		return
	}
	_ = writeResponse(bw, req, 200, contentType, body, modTime, etag, extras, keep)
}

func nginxErrorPage(status int) []byte {
	return []byte("<html>\r\n<head><title>" + strconv.Itoa(status) + " " + reasonPhrase(status) +
		"</title></head>\r\n<body>\r\n<center><h1>" + strconv.Itoa(status) + " " +
		reasonPhrase(status) + "</h1></center>\r\n<hr><center>" + frontendToken +
		"</center>\r\n</body>\r\n</html>\r\n")
}

func (s *runtimeState) writeError(bw *bufio.Writer, req *requestHead, status int, keep bool) {
	body := nginxErrorPage(status)
	_ = writeResponse(bw, req, status, "text/html", body, time.Time{}, "", nil, keep)
}

// redirectIndex reproduces nginx's two directory redirects.
//
// A static nginx answers:
//
//	GET /index.html      301  Location: http://<host>/
//	GET /home/           301  Location: http://<host>/home
//	GET /home/index.html 301  Location: http://<host>/home/
//
// Both are absolute URIs built from the request's own Host, which is why the
// Location line is worth checking: a server that answers 200 for /index.html
// has routing, and routing is the difference between a static site and a
// service pretending to be one.
//
// Returns true when a response was written: a redirect, or a 400 when the
// redirect needs a Host the request does not have.
func (s *runtimeState) redirectIndex(bw *bufio.Writer, req *requestHead, keep bool) bool {
	if req.method != "GET" && req.method != "HEAD" {
		return false
	}
	path := req.path
	if !strings.HasPrefix(path, "/") {
		return false
	}

	var location string
	switch {
	case path == "/index.html":
		location = "/"
	case path == "/home/index.html":
		location = "/home/"
	case strings.HasSuffix(path, "/index.html"):
		location = strings.TrimSuffix(path, "index.html")
	case path != "/" && strings.HasSuffix(path, "/"):
		// A trailing slash on a path that is not a real directory is a 404 in
		// nginx, not a redirect. Only /home/ exists as a directory here.
		if trimTrailingSlash(path) != "/home" {
			return false
		}
		location = trimTrailingSlash(path)
	default:
		return false
	}

	host := frontendHost(req, "")
	if host == "" {
		// No Host to build the absolute Location from. nginx answers 400
		// here; answering 200 by falling through to the homepage switch
		// below gave the same URL two answers, and serving the index as a
		// page is what a server with routing does, not a static site. The
		// 400 is written with the caller's keep value, so the header and
		// the return value agree and the client may retry with a Host on
		// the same connection.
		s.writeError(bw, req, 400, keep)
		return true
	}
	body := nginxErrorPage(301)
	_ = writeResponse(bw, req, 301, "text/html", body, time.Time{}, "",
		[]headerPair{{"Location", "http://" + host + location}}, keep)
	return true
}

// ---------------------------------------------------------------------------
// static assets
// ---------------------------------------------------------------------------

// staticAsset serves one file from the virtual /assets/ directory.
//
// A page with no external requests is unusual in a way that is easy to check:
// every real site ships a stylesheet, a font, or an image, and a crawler that
// fetches one and gets the nginx 404 page learns that the "static site" has
// exactly one file. These are small on purpose, and they cost nothing at
// runtime because each is generated once from constants.
//
// The stylesheet is the one asset every crawler asks for, and it is always
// answered with real CSS. The font is a WOFF2 subset built from constants
// (see frontend_assets.go); the CSS lists local() first, so a declined
// download costs one request and no visual difference.
func (s *runtimeState) staticAsset(path string) ([]byte, string, time.Time, bool) {
	// Dates come from the deployment anchor, not the clock: the same asset
	// must report the same Last-Modified on every request, or a restart
	// (or a new day) moves it.
	now := s.site().anchor()
	switch path {
	case "/assets/app.css":
		return []byte(assetCSS), "text/css; charset=utf-8", s.site().assetModTime("css", now), true
	case "/assets/fonts/inter-subset.woff2":
		if body := fontSubset(); body != nil {
			return body, "font/woff2", s.site().assetModTime("font", now), true
		}
		// The build failed (Brotli error): no font is better than a corrupt
		// one, so this answers like any other missing asset.
		return nil, "", time.Time{}, false
	case "/assets/img/mark.svg":
		return []byte(assetMarkSVG), "image/svg+xml", s.site().assetModTime("mark", now), true
	}
	return nil, "", time.Time{}, false
}

const assetCSS = `@font-face{font-family:"Inter";src:local("Inter"),local("Inter Display"),url("/assets/fonts/inter-subset.woff2") format("woff2");font-weight:100 900;font-display:swap}
:root{--bg:#F6F5F1;--surface:#FFF;--text:#16171A;--muted:#646872;--border:rgba(22,23,26,.09);--accent:#2457F5;--radius:14px}
[data-theme=dark]{--bg:#0E0F12;--surface:#15171C;--text:#F2F3F5;--muted:#8E94A0;--border:rgba(255,255,255,.08);--accent:#5C85FF}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font:16px/1.6 "Inter",ui-sans-serif,-apple-system,Segoe UI,Roboto,sans-serif}
.container{width:100%;max-width:1080px;margin:0 auto;padding:0 24px}
a{color:inherit;text-decoration:none}
.btn{display:inline-flex;align-items:center;gap:8px;padding:10px 18px;border-radius:999px;background:var(--text);color:var(--bg);font-size:14px;font-weight:500}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:24px}
.muted{color:var(--muted)}
@media(max-width:720px){.container{padding:0 18px}}
`

const assetMarkSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="32" height="32"><rect width="32" height="32" rx="8" fill="#141517"/><path d="M10 10h4v12h-4zM16 16l6-6v4.5L18.5 18 22 21.5V26l-6-6z" fill="#F7F7F5"/></svg>`

// faviconICO is a 32x32 32bpp icon: ICONDIR (6 bytes), one ICONDIRENTRY
// (16 bytes), then the ICONIMAGE -- a BITMAPINFOHEADER with no palette and no
// AND mask, followed by bottom-up BGRA pixels.
//
// The offsets below are the whole format. They are written out rather than
// packed through a struct because a mistake here is invisible until a browser
// silently ignores the icon:
//
//	 0 ICONDIR.reserved(2)  2 ICONDIR.type(2)=1  4 ICONDIR.count(2)=1
//	 6 width(1)  7 height(1)  8 colors(1)  9 reserved(1)
//	10 planes(2)  12 bpp(2)  14 bytesInRes(4)  18 imageOffset(4)
//	22 BITMAPINFOHEADER (40 bytes, little endian)
//	62 pixel data
//
// biHeight is doubled so the decoder knows there is no AND mask.
var faviconICO = func() []byte {
	const w, h = 32, 32
	body := w * h * 4
	const dirLen = 6 + 16
	const dibLen = 40
	out := make([]byte, dirLen+dibLen+body)

	// ICONDIR
	out[2] = 1 // type: icon
	out[4] = 1 // one image

	// ICONDIRENTRY
	out[6] = w
	out[7] = h
	out[8] = 0 // palette size
	out[9] = 0 // reserved

	le16 := func(off int, v uint16) {
		out[off] = byte(v)
		out[off+1] = byte(v >> 8)
	}
	le32 := func(off int, v uint32) {
		out[off] = byte(v)
		out[off+1] = byte(v >> 8)
		out[off+2] = byte(v >> 16)
		out[off+3] = byte(v >> 24)
	}

	le16(10, 1)                   // planes
	le16(12, 32)                  // bits per pixel
	le32(14, uint32(dibLen+body)) // bytes in resource
	le32(18, uint32(dirLen))      // offset to the image

	// BITMAPINFOHEADER, starting at 22:
	//   22 biSize(4)   26 biWidth(4)   30 biHeight(4)
	//   34 biPlanes(2) 36 biBitCount(2) 38 biCompression(4)
	//   42 biSizeImage(4)  46 biXPelsPerMeter(4)  50 biYPelsPerMeter(4)
	//   54 biClrUsed(4)   58 biClrImportant(4)
	le32(22, dibLen)       // biSize
	le32(26, w)            // biWidth
	le32(30, h*2)          // biHeight, doubled => no AND mask
	le16(34, 1)            // biPlanes
	le16(36, 32)           // biBitCount
	le32(38, 0)            // biCompression: BI_RGB
	le32(42, uint32(body)) // biSizeImage

	// Pixels: a rounded dark plate with a light notch, bottom-up.
	px := dirLen + dibLen
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := px + ((h-1-y)*w+x)*4
			edge := x == 0 || y == 0 || x == w-1 || y == h-1
			corner := (x < 5 || x > w-6) && (y < 5 || y > h-6)
			notch := x >= 11 && x <= 13 && y >= 10 && y <= 21
			notch = notch || (x >= 17 && x <= 21 && y >= 14 && y <= 17)
			switch {
			case edge || corner:
				out[i], out[i+1], out[i+2], out[i+3] = 0, 0, 0, 0
			case notch:
				out[i], out[i+1], out[i+2], out[i+3] = 245, 247, 247, 255
			default:
				out[i], out[i+1], out[i+2], out[i+3] = 23, 21, 20, 255
			}
		}
	}
	return out
}()

// appleTouchIcon is a 180x180 PNG. Built once, same as the ICO.
var appleTouchIcon = buildTouchIcon()

// fontSubset is built lazily: the WOFF2 writer allocates a few buffers and a
// deployment that never serves the font should not pay for it at boot.
var (
	fontOnce sync.Once
	fontData []byte
)

func fontSubset() []byte {
	fontOnce.Do(func() {
		fontData = buildWoff2Subset()
	})
	return fontData
}

// ---------------------------------------------------------------------------
// routing
// ---------------------------------------------------------------------------

func (s *runtimeState) tokenOK(got, want string) bool {
	if want == "" {
		return false
	}
	a := sha256.Sum256([]byte(got))
	b := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// respond answers one request. Returns whether the connection should stay open.
func (s *runtimeState) respond(bw *bufio.Writer, req *requestHead, keep bool) bool {
	// nginx's static handler answers 301 to the directory when a request names
	// the index file outright, and to the trailing-slash form when a request
	// names a directory. Both are absolute redirects in the Host the client
	// used. Checked before the method gate because nginx redirects before it
	// decides the method is unsupported.
	if s.redirectIndex(bw, req, keep) {
		return keep
	}

	// Methods nginx rejects on a static site, with an html body and a length.
	//
	// OPTIONS belongs in this list, not in the allowed set. ngx_http_static_
	// module handles GET and HEAD and nothing else, and the 405 it produces
	// carries `Allow: GET, HEAD`. Answering OPTIONS with 204 + an Allow header
	// is a CORS-shaped reply that no plain nginx static site ever emits, and
	// `curl -X OPTIONS -i` is a one-line test for it.
	if !methodAllowedByStatic(req.method) {
		body := nginxErrorPage(405)
		_ = writeResponse(bw, req, 405, "text/html", body, time.Time{}, "",
			[]headerPair{{"Allow", "GET, HEAD"}}, keep)
		return keep
	}

	path := req.path
	// Absolute-form targets belong to the proxy path, never to the static site.
	if strings.Contains(path, "://") || strings.ContainsAny(path, "\\\x00") {
		s.writeError(bw, req, 400, false)
		return false
	}
	if len(path) > 4096 {
		s.writeError(bw, req, 414, false)
		return false
	}

	// subscription endpoint
	if s.subPath != "" && trimTrailingSlash(path) == trimTrailingSlash("/"+s.subPath) {
		want := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", ""))
		if want != "" {
			tok := queryValue(req.query, "token")
			if tok == "" {
				tok = req.headers["x-sub-token"]
			}
			if !s.tokenOK(tok, want) {
				s.writeError(bw, req, 404, keep)
				return keep
			}
		}
		s.mu.RLock()
		sub := s.cachedSub
		s.mu.RUnlock()
		if sub == "" {
			// Not ready yet: the background goroutine fills cachedSub a
			// few seconds after boot. Do not refresh synchronously here --
			// refreshSubscription calls detectPublicIP when the IP is
			// empty, and that outbound probe would hold this request open
			// for the probe's whole timeout. A 503 with Retry-After is
			// what a subscription client retries on; a placeholder address
			// (127.0.0.1) would be a dead node, which is worse.
			_ = writeResponse(bw, req, 503, "text/plain; charset=utf-8", []byte("subscription not ready\n"),
				time.Time{}, "", []headerPair{{"Retry-After", "10"}, {"Cache-Control", "no-store"}}, keep)
			return keep
		}
		s.publishSubscriptionFile(sub)
		_ = writeResponse(bw, req, 200, "text/plain; charset=utf-8", []byte(sub),
			time.Time{}, "", []headerPair{{"Cache-Control", "no-store"}}, keep)
		return keep
	}

	switch path {
	case "/healthz", "/health", "/ping":
		// Local health only: a human on the box can tell "process alive"
		// from "mux dead" without the endpoints being visible to anyone
		// else. Anything not loopback gets the same 404 an unknown path
		// gets -- there is no "403, but yes I am here".
		if !isLoopbackAddr(req.remote) {
			s.writeError(bw, req, 404, keep)
			return keep
		}
		_ = writeResponse(bw, req, 200, "text/plain", []byte("ok"), time.Time{}, "", nil, keep)
		return keep
	case "/", "/index.html", "/home":
		page := s.page()
		extras := []headerPair{
			{"Cache-Control", "public, max-age=60"},
			{"X-Content-Type-Options", "nosniff"},
			{"X-Frame-Options", "SAMEORIGIN"},
		}
		serveRangeable(bw, req, keep, "text/html", page.body, page.modTime, page.etag, extras)
		return keep
	case "/robots.txt":
		s.mu.RLock()
		robotsFallback := s.argoDomain
		s.mu.RUnlock()
		// Rules come from the site identity, so two deployments do not publish
		// the same list. A robots.txt whose only content is "Allow: /" is rarer
		// than one that keeps a crawler out of the paths a real site does not
		// want indexed, and the Sitemap line points at a file served below.
		var rb strings.Builder
		rb.WriteString("User-agent: *\r\n")
		for _, p := range s.site().robotsDisallow() {
			rb.WriteString("Disallow: " + p + "\r\n")
		}
		rb.WriteString("Allow: /\r\n")
		if host := frontendHost(req, robotsFallback); host != "" {
			rb.WriteString("Sitemap: https://" + host + "/sitemap.xml\r\n")
		}
		_ = writeResponse(bw, req, 200, "text/plain", []byte(rb.String()),
			time.Time{}, "", nil, keep)
		return keep
	case "/sitemap.xml":
		s.mu.RLock()
		sitemapFallback := s.argoDomain
		s.mu.RUnlock()
		host := frontendHost(req, sitemapFallback)
		if host == "" {
			s.writeError(bw, req, 400, false)
			return false
		}
		_ = writeResponse(bw, req, 200, "application/xml",
			s.sitemap(host), s.site().lastModified(s.site().anchor()), "", nil, keep)
		return keep
	case "/favicon.svg":
		body := []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#141517"/></svg>`)
		serveRangeable(bw, req, keep, "image/svg+xml", body, time.Time{}, "",
			[]headerPair{{"Cache-Control", "public, max-age=86400"}})
		return keep
	case "/favicon.ico":
		// A real 32x32 ICO. A page whose <link rel="icon"> is an inline data:
		// URI still gets requested at /favicon.ico by every browser that has it
		// cached from an earlier visit and by every crawler that does not parse
		// the link tag -- and returning the nginx 404 page there is the single
		// most common "this is not really a static site" tell.
		etag := nginxETag(faviconICO)
		serveRangeable(bw, req, keep, "image/x-icon", faviconICO, s.site().assetModTime("favicon", s.site().anchor()),
			etag, []headerPair{{"Cache-Control", "public, max-age=86400"}})
		return keep
	case "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png":
		etag := nginxETag(appleTouchIcon)
		serveRangeable(bw, req, keep, "image/png", appleTouchIcon,
			s.site().assetModTime("touch", s.site().anchor()), etag,
			[]headerPair{{"Cache-Control", "public, max-age=86400"}})
		return keep
	}

	// Static asset directory. Real sites ship these next to the HTML, and a
	// page with zero external requests is itself unusual: the browser cache
	// never has anything to revalidate, and `curl -I /assets/...` is a cheap
	// probe that would otherwise 404 on a site that claims to have assets.
	if strings.HasPrefix(path, "/assets/") {
		if body, ctype, mt, ok := s.staticAsset(path); ok {
			etag := nginxETag(body)
			serveRangeable(bw, req, keep, ctype, body, mt, etag,
				[]headerPair{{"Cache-Control", "public, max-age=604800"}})
			return keep
		}
	}

	// Content pages. These exist so the sitemap is not a lie: a crawler that
	// follows it finds a real document at every URL, dated consistently with
	// the page it was listed from.
	if page, ok := s.pageFor(path); ok {
		etag := nginxETag(page.body)
		extras := []headerPair{
			{"Cache-Control", "public, max-age=300"},
			{"X-Content-Type-Options", "nosniff"},
			// The landing page already sends this; the content pages did
			// not, which is not how a uniform add_header behaves -- a real
			// nginx would send the same security headers on every HTML
			// page, not only the index.
			{"X-Frame-Options", "SAMEORIGIN"},
		}
		serveRangeable(bw, req, keep, "text/html", page.body, page.modified, etag, extras)
		return keep
	}

	s.writeError(bw, req, 404, keep)
	return keep
}

// frontendHost returns the request Host in a form safe to embed in a sitemap
// or robots file. Host is attacker-controlled, so only hostname characters,
// an optional port, and IPv6 brackets are accepted.
func frontendHost(req *requestHead, fallback string) string {
	host := strings.TrimSpace(req.headers["host"])
	if host == "" {
		host = strings.TrimSpace(fallback)
	}
	if host == "" {
		return ""
	}
	// A bracketed IPv6 literal is the one Host shape whose body contains a
	// character the loop below rejects. Strip the brackets first, validate the
	// address, and put them back -- otherwise a v6 deployment's robots.txt and
	// 301 Location are silently dropped.
	if strings.HasPrefix(host, "[") {
		if end := strings.IndexByte(host, ']'); end > 0 {
			inner := host[1:end]
			rest := host[end+1:]
			if net.ParseIP(inner) == nil || net.ParseIP(inner).To4() != nil {
				return ""
			}
			if rest != "" {
				if !strings.HasPrefix(rest, ":") {
					return ""
				}
				for i := 1; i < len(rest); i++ {
					if rest[i] < '0' || rest[i] > '9' {
						return ""
					}
				}
			}
			return host
		}
		return ""
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':' {
			continue
		}
		return ""
	}
	return host
}

// isLoopbackAddr reports whether addr (a RemoteAddr string, "ip:port" or
// "[v6]:port") is a loopback address. Only the loopback gets the health
// endpoints; an empty or unparsable address is not loopback.
func isLoopbackAddr(addr string) bool {
	if addr == "" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func trimTrailingSlash(p string) string {
	for len(p) > 1 && strings.HasSuffix(p, "/") {
		p = p[:len(p)-1]
	}
	return p
}

func queryValue(query, key string) string {
	for _, pair := range strings.Split(query, "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		if k == key {
			return v
		}
	}
	return ""
}

func matchETag(header, etag string) bool {
	if header == "" || etag == "" {
		return false
	}
	norm := strings.TrimPrefix(strings.TrimSpace(etag), "W/")
	for _, item := range strings.Split(header, ",") {
		tok := strings.TrimSpace(item)
		if tok == "*" {
			return true
		}
		tok = strings.TrimPrefix(tok, "W/")
		if tok == etag || tok == norm ||
			strings.Trim(tok, `"`) == strings.Trim(norm, `"`) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// connection serving
// ---------------------------------------------------------------------------

// serveFrontend answers HTTP on an already-accepted connection. `first` holds
// bytes the multiplexer consumed while sniffing, and is replayed in front.
func (s *runtimeState) serveFrontend(conn net.Conn, first []byte) {
	// Close with a half-close first, then the full close.
	//
	// A bare conn.Close() right after a write discards whatever is still in the
	// socket buffer and sends RST instead of FIN, so a peer that was answered
	// with a 400 sees ECONNRESET and no response at all. CloseWrite flushes and
	// shuts the send side, which is what makes the 400 reach the scanner; the
	// full Close then releases the descriptor.
	defer func() {
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = conn.Close()
	}()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	var r io.Reader = conn
	if len(first) > 0 {
		r = io.MultiReader(bytes.NewReader(first), conn)
	}
	br := bufio.NewReaderSize(r, 4096)
	bw := bufio.NewWriterSize(conn, 4096)

	for served := 0; served < maxRequestsConn; served++ {
		_ = conn.SetReadDeadline(time.Now().Add(headReadTimeout))

		raw, req, err := readRequestHead(br)
		if err == errHeadTooLarge {
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			s.writeError(bw, nil, 431, false)
			return
		}
		if err != nil {
			if err == errBadRequest {
				_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
				s.writeError(bw, nil, 400, false)
			}
			return
		}

		// nginx enforces a header count limit before it parses anything else,
		// and answers 400 for a request that exceeds it.
		if headerTooMany(raw) {
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			s.writeError(bw, nil, 400, false)
			return
		}

		// The peer address rides on the request so the router can tell a
		// loopback health check from any other client.
		if conn.RemoteAddr() != nil {
			req.remote = conn.RemoteAddr().String()
		}

		// A relayed client arrives through the connector as plain HTTP on this
		// port. The vmess+ws inbound listens on a loopback-only port, so the
		// upgrade is handed to it here. Without this branch the connector
		// delivered /ws to the static site, answered 404, and the vmess entry
		// "connected but carried nothing" -- which is the failure that looks
		// like a broken node.
		if s.isRelayUpgrade(req) {
			s.serveRelay(conn, br, raw)
			return
		}

		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		// nginx's keepalive_requests default is 100; the connection closes
		// after the hundredth response. Unbounded keep-alive is what a
		// hand-written server does and a stock nginx does not.
		keep := req.keepAlive && served < nginxKeepaliveRequests-1
		more := s.respond(bw, req, keep)
		s.logAccess(conn, req)
		if !more || !keep {
			return
		}
		// Park on the keep-alive timeout rather than the header timeout.
		_ = conn.SetReadDeadline(time.Now().Add(idleKeepAlive))
	}
}

// logAccess writes one nginx combined-format line for a served request.
//
// The log is a prop, not a feature: it exists so that a reviewer who looks for
// one finds it, with the format and the fields a real deployment produces. It
// is written after the response so the status and the byte count are the ones
// that actually went out.
//
// The target is redacted before it is written (see redactLogTarget): a log
// line that printed the subscription path would hand the node list to anyone
// who can read the file, no request needed -- every successful fetch,
// including the operator's own first one, would write the secret down.
func (s *runtimeState) logAccess(conn net.Conn, req *requestHead) {
	if s.accessLog == nil || req == nil {
		return
	}
	s.accessLog.Write(
		clientKey(conn),
		req.method, s.redactLogTarget(req.target), req.proto,
		req.logStatus, req.logBytes,
		s.redactLogReferer(req.headers["referer"]),
		req.headers["user-agent"],
	)
}

// redactLogTarget removes the secrets a request target can carry.
//
// The rule is secret-based, not shape-based: the live subscription path,
// the live access token and the node UUID are replaced wherever they occur
// -- in the path, in any query parameter's value, or percent-encoded --
// because a shape rule ("one 16-hex segment", "a token= parameter") only
// recognises the spellings it was written for, and the secret can arrive
// in others: a referer carrying "?token=", a path hidden in a "?next="
// value, a percent-encoded path. A dead 16-hex probe path is
// indistinguishable from the live one in the log, so any single 16-hex
// path segment reads as the placeholder "/<sub>" as well; no page the
// site serves has that shape, so nothing real is hidden. The method,
// status and byte count are untouched: the line still says a fetch
// happened, and when, and how big it was -- just not where.
func (s *runtimeState) redactLogTarget(target string) string {
	if target == "" {
		return target
	}
	return s.redactSecrets(target)
}

// redactLogReferer applies the same treatment to the referer slot: a client
// that arrived from the subscription URL would otherwise paste the path
// and the token into the log through the back door.
func (s *runtimeState) redactLogReferer(ref string) string {
	if ref == "" {
		return ref
	}
	return s.redactSecrets(ref)
}

// redactSecrets removes the deployment's secrets from one log field, in
// either spelling they can arrive in: raw, or percent-encoded.
//
// The raw text is redacted first (secret values, the token= parameter
// name, the UUID, any 16-hex path segment). Then the percent-decoded copy
// is redacted the same way, decoding repeatedly to a fixed point: if
// decoding reveals a secret the raw text hid ("/%61f709b..." decodes to
// the live path, "%2561f709b..." to the same after two rounds), the
// decoded redacted form is what gets logged -- a line that reads exactly
// like the request had arrived unencoded, which is what nginx would have
// logged for the unencoded spelling. If decoding reveals nothing, the raw
// redacted text stands, so an ordinary percent-encoded URL stays
// byte-identical in the log. The loop is capped at six rounds as a work
// bound, not a secrecy boundary: a seventh encoding still logs the
// encoded blob verbatim, but the blob carries no secret bytes, and each
// extra round is one more linear pass over every log line.
func (s *runtimeState) redactSecrets(text string) string {
	redacted := s.redactSecretsRaw(text)
	decoded := text
	for i := 0; i < 6; i++ {
		next := loosePercentDecode(decoded)
		if next == decoded {
			break
		}
		decoded = next
	}
	if decoded != text {
		if decRedacted := s.redactSecretsRaw(decoded); decRedacted != decoded {
			return decRedacted
		}
	}
	return redacted
}

// redactSecretsRaw is the single-pass rule over one spelling of a log
// field: the known secret values first (they match wherever they sit,
// including inside an arbitrary query parameter's value), then the shape
// backstops for a secret whose value this process does not know -- any
// token= parameter, and any lone 16-hex path segment.
func (s *runtimeState) redactSecretsRaw(text string) string {
	if s.subPath != "" {
		text = strings.ReplaceAll(text, "/"+s.subPath, "/<sub>")
		text = strings.ReplaceAll(text, s.subPath, "<sub>")
	}
	if tok := strings.TrimSpace(s.getEnv("ACCESS_TOKEN", "")); tok != "" {
		text = strings.ReplaceAll(text, tok, "***")
	}
	if s.uuid != "" {
		text = strings.ReplaceAll(text, s.uuid, "<uuid>")
	}
	path, query, hasQuery := strings.Cut(text, "?")
	if trimTrailingSlash(path) == "/<sub>" {
		path = "/<sub>"
	}
	path = redactHexSegments(path)
	if !hasQuery {
		return path
	}
	return path + "?" + redactTokenParams(query)
}

// redactHexSegments replaces any path segment that is exactly 16 hex
// digits with the subscription placeholder. The live path is one such
// segment, and so is any dead probe path; a segment anywhere in the path
// (a referer's path, a value smuggled into a query string that decoded
// back into a path) reads the same.
func redactHexSegments(path string) string {
	if !strings.Contains(path, "/") {
		return path
	}
	parts := strings.Split(path, "/")
	changed := false
	for i, seg := range parts {
		if len(seg) == 16 {
			hexOnly := true
			for j := 0; j < len(seg); j++ {
				if !isHex(seg[j]) {
					hexOnly = false
					break
				}
			}
			if hexOnly {
				parts[i] = "<sub>"
				changed = true
			}
		}
	}
	if !changed {
		return path
	}
	return strings.Join(parts, "/")
}

// loosePercentDecode decodes %XX escapes (either case); a '%' not followed
// by two hex digits is left as-is.
func loosePercentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(hexVal(s[i+1])<<4 | hexVal(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// isHexPathSegment reports whether path is one 16-hex-digit segment: the
// shape of a derived subscription path, and of nothing the site serves.
func isHexPathSegment(path string) bool {
	if len(path) != 17 || path[0] != '/' {
		return false
	}
	for i := 1; i < len(path); i++ {
		if !isHex(path[i]) {
			return false
		}
	}
	return true
}

// redactTokenParams replaces the value of any token= parameter with "***".
// The parameter name is what the subscription endpoint reads, so it is the
// one credential that can arrive in a URL.
func redactTokenParams(query string) string {
	parts := strings.Split(query, "&")
	for i, pair := range parts {
		k, _, ok := strings.Cut(pair, "=")
		if ok && strings.EqualFold(k, "token") {
			parts[i] = k + "=***"
		}
	}
	return strings.Join(parts, "&")
}

// isRelayUpgrade reports whether the request is the tunnelled WebSocket
// handshake that belongs to the vmess inbound.
//
// Both conditions are checked. The path alone would let an ordinary probe reach
// the inbound (a needless difference in answers), and the header alone would
// hijack a request aimed at the site's own paths. Together they identify the
// one shape a relayed node produces.
func (s *runtimeState) isRelayUpgrade(req *requestHead) bool {
	if req == nil || req.method != "GET" {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(req.headers["upgrade"]), "websocket") {
		return false
	}
	s.mu.RLock()
	disabled := s.disableArgo
	s.mu.RUnlock()
	if disabled {
		return false
	}
	return trimTrailingSlash(req.path) == "/ws"
}

// serveRelay forwards an already-parsed WebSocket handshake to the loopback
// vmess inbound and then splices the two connections.
//
// `head` already includes the bytes the multiplexer consumed while sniffing,
// so it is written as-is and nothing is replayed twice. `br` may still hold
// bytes that arrived with the handshake (early data); those are forwarded
// before the splice starts, or the inbound would see a gap.
func (s *runtimeState) serveRelay(conn net.Conn, br *bufio.Reader, head []byte) {
	up, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", s.argoPort), 8*time.Second)
	if err != nil {
		return
	}
	defer up.Close()

	// The HTTP path set deadlines for the head exchange. A tunnel connection is
	// long-lived, so both ends go back to no deadline before the splice.
	_ = conn.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	if tc, ok := up.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	if _, err := up.Write(head); err != nil {
		return
	}
	if n := br.Buffered(); n > 0 {
		if _, err := io.CopyN(up, br, int64(n)); err != nil {
			return
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, conn)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, up)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

// serveFrontendListener accepts on a listener the camouflage site owns directly
// (the transport on its own port).
// listenFrontend binds synchronously so service_start can report the failure,
// then serves in the background.
func (s *runtimeState) listenFrontend(listenAddr string) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.tcpLn = ln
	s.mu.Unlock()
	go s.serveFrontendListener(ln)
	return nil
}

func (s *runtimeState) serveFrontendListener(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.stopChan():
				return
			default:
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}
		if !s.admitConn(conn) {
			continue
		}
		go func(c net.Conn) {
			defer s.releaseConn(clientKey(c))
			// This listener only ever serves the static site, so the rate limit
			// applies to every connection here -- there is no TLS client to
			// confuse. The multiplexer's path applies it after the first-byte
			// sniff instead. No Retry-After, same as the multiplexer path:
			// nginx's limit_req 503 carries none.
			if !s.limiter.allow(clientKey(c)) {
				_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
				body := nginxErrorPage(503)
				_, _ = c.Write([]byte("HTTP/1.1 503 Service Temporarily Unavailable\r\n" +
					"Server: " + frontendToken + "\r\nDate: " + httpDate(time.Now()) + "\r\n" +
					"Content-Type: text/html\r\n" +
					"Content-Length: " + strconv.Itoa(len(body)) + "\r\n" +
					"Connection: close\r\n\r\n" + string(body)))
				_ = c.Close()
				return
			}
			s.serveFrontend(c, nil)
		}(conn)
	}
}

const (
	// maxConnPerIP is the live-connection ceiling for one client key
	// (one v4 address, or one v6 /64). 32 is generous for a single
	// deployment -- a proxy client multiplexes many streams over one TCP
	// connection, and a browser page is a handful -- and small enough
	// that one address can no longer take the whole 512-slot semaphore.
	maxConnPerIP = 32
	// maxConnClients bounds the per-IP table itself. It can only fill
	// while that many keys each hold a live connection, which the 512
	// semaphore already makes impossible; the cap is a backstop against
	// unbounded map growth, and a full table fails closed.
	maxConnClients = 4096
	// connLiveIdle is how long an entry may go untouched before the
	// sweep drops it. Entries normally leave the moment their last
	// connection closes, so the sweep only ever fires for a caller
	// that admitted without releasing -- today there is none, both
	// callers defer releaseConn -- and dropping such an entry can only
	// under-count that key, never drop a live connection.
	connLiveIdle = 30 * time.Minute
)

// ipLiveConn is one entry of the per-IP live-connection table.
type ipLiveConn struct {
	count int
	last  time.Time
}

// admitConn implements the concurrency ceiling the Node build has and this one
// did not: without it a few hundred slow clients are enough to exhaust a small
// instance, because every accepted socket costs a goroutine and its buffers.
//
// Two ceilings, in order: first the per-IP one, then the global one. The
// per-IP check has to live here -- before the first byte is read, on the
// path both the plain-HTTP listener and the TLS multiplexer take -- because
// the request rate limiter only ever sees non-TLS HTTP, and a per-IP cap
// applied after the sniff would leave the TLS side unbounded.
func (s *runtimeState) admitConn(conn net.Conn) bool {
	key := clientKey(conn)
	if !s.admitIP(key) {
		// Shed silently, like the semaphore-full branch below: no
		// response is written before the first byte is read, so an
		// HTTP error page here would corrupt a TLS handshake.
		_ = conn.Close()
		return false
	}
	select {
	case s.connSem <- struct{}{}:
		return true
	default:
		// The semaphore is full: undo the per-IP count, then shed the
		// way a busy nginx does, instead of queueing forever.
		s.releaseIP(key)
		_ = conn.Close()
		return false
	}
}

// admitIP records one live connection for key, refusing when the key is
// already at the per-IP ceiling or when the table itself is full. A key
// with no address to key on (a nil connection, a unix socket) is not
// limited: refusing it would block the callers that have no peer at all.
func (s *runtimeState) admitIP(key string) bool {
	if key == "" {
		return true
	}
	now := time.Now()
	s.connLiveMu.Lock()
	defer s.connLiveMu.Unlock()
	if s.connLive == nil {
		s.connLive = make(map[string]*ipLiveConn)
	}
	// Drop stale entries occasionally, the same shape as the rate
	// limiter's GC: a long-running process that never forgets an
	// address leaks one map entry per source.
	if now.Sub(s.connLiveGC) > time.Minute {
		for k, e := range s.connLive {
			if now.Sub(e.last) > connLiveIdle {
				delete(s.connLive, k)
			}
		}
		s.connLiveGC = now
	}
	if e, ok := s.connLive[key]; ok {
		if e.count >= maxConnPerIP {
			return false
		}
		e.count++
		e.last = now
		return true
	}
	if len(s.connLive) >= maxConnClients {
		return false
	}
	s.connLive[key] = &ipLiveConn{count: 1, last: now}
	return true
}

// releaseIP drops one live connection for key, removing the entry when its
// last connection closes so the table only ever holds live connections.
func (s *runtimeState) releaseIP(key string) {
	if key == "" {
		return
	}
	s.connLiveMu.Lock()
	defer s.connLiveMu.Unlock()
	if s.connLive == nil {
		return
	}
	if e, ok := s.connLive[key]; ok {
		if e.count <= 1 {
			delete(s.connLive, key)
		} else {
			e.count--
			e.last = time.Now()
		}
	}
}

func (s *runtimeState) releaseConn(key string) {
	s.releaseIP(key)
	select {
	case <-s.connSem:
	default:
	}
}
func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Container-aware runtime tuning.
//
// A Pterodactyl (Pterodactyl server is a container with a hard memory and CPU quota,
// usually far below what the host advertises. Go reads neither quota by
// default: it sizes itself from the *host's* total RAM and CPU count, so inside
// a 256 MB / 1-core allocation it happily grows a heap sized for a 32 GB
// machine. The observable results are:
//
//   * RSS climbs until the cgroup kills the process (OOM kill, no trace, not
//     even a log line -- which also violates the "logs stay clean" requirement
//     because there is nothing to see at all);
//   * the GC target sits above the limit, so every GC cycle is the losing side
//     of a fight it cannot win;
//   * GOMAXPROCS matches host cores, so N OS threads thrash over one core's
//     worth of quota, and the scheduler spends its budget on preemption.
//
// Reading the quota once at startup and setting GOMEMLIMIT / GOMAXPROCS to it
// fixes all three.
//
// The fraction is not constant. A fixed 0.62 leaves ~79 MB of heap on a 128 MB
// allocation, which sounds fine until the runtime's own non-heap memory is
// counted: goroutine stacks, span metadata, the zstd decoder arena, and the
// per-connection buffers (CONN_LIMIT x 2 x 4 KiB) all sit outside the Go heap
// and outside GOMEMLIMIT. On 256 MB that overhead fit in the remaining 38%; on
// 128 MB the same 38% is 49 MB and the process gets killed while the heap still
// looks healthy.
//
// So small allocations get a smaller fraction and a matching connection
// ceiling: the goal is to survive at 128 MB, not to use every byte of it.

const (
	// Bands, largest limit first. The first match wins.
	//
	//   limit >= 512 MB : 0.80, overhead is a rounding error
	//   limit >= 256 MB : 0.72, the measured optimum
	//   limit >= 192 MB : 0.66
	//   limit >= 128 MB : 0.45, leaves ~66 MB for everything outside the heap
	//   below 128 MB    : 0.40, and the connection ceiling comes down with it
	memFractionLarge  = 0.80
	memFractionNormal = 0.72
	memFractionSmall  = 0.66
	memFractionTight  = 0.45
	memFractionFloor  = 0.40

	// A heap limit below this is worse than none: the runtime spends its whole
	// budget in GC and never finishes starting.
	minHeapTarget = 32 << 20
)

// cgroupRoot is a variable so the parsers can be unit-tested against a fixture
// tree instead of the live one.
var cgroupRoot = "/sys/fs/cgroup"

func readFileTrim(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// cgroupMemoryLimit returns the memory ceiling in bytes, or 0 when unlimited.
// Handles both cgroup v2 (memory.max) and v1 (memory.limit_in_bytes), including
// the container's own nested path.
func cgroupMemoryLimit() int64 {
	candidates := []string{
		cgroupRoot + "/memory.max",                   // v2 hard
		cgroupRoot + "/memory/memory.limit_in_bytes", // v1
	}
	for _, p := range candidates {
		v, ok := readFileTrim(p)
		if !ok || v == "" || v == "max" {
			continue
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			continue
		}
		// v1 reports a huge sentinel when unlimited.
		if n >= 1<<60 {
			continue
		}
		return n
	}
	return 0
}

// cgroupCPUQuota returns the effective CPU limit in whole cores, or 0.
// v2: "max 100000" or "50000 100000";  v1: cfs_quota_us / cfs_period_us.
func cgroupCPUQuota() int {
	if v, ok := readFileTrim(cgroupRoot + "/cpu.max"); ok && v != "" {
		fields := strings.Fields(v)
		if len(fields) == 2 && fields[0] != "max" {
			quota, err1 := strconv.ParseInt(fields[0], 10, 64)
			period, err2 := strconv.ParseInt(fields[1], 10, 64)
			if err1 == nil && err2 == nil && quota > 0 && period > 0 {
				cores := int((quota + period - 1) / period)
				if cores > 0 {
					return cores
				}
			}
		}
		return 0
	}
	quota, ok1 := readFileTrim(cgroupRoot + "/cpu/cpu.cfs_quota_us")
	period, ok2 := readFileTrim(cgroupRoot + "/cpu/cpu.cfs_period_us")
	if ok1 && ok2 {
		q, err1 := strconv.ParseInt(quota, 10, 64)
		p, err2 := strconv.ParseInt(period, 10, 64)
		if err1 == nil && err2 == nil && q > 0 && p > 0 {
			return int((q + p - 1) / p)
		}
	}
	return 0
}

// heapFraction picks the share of the container limit that may become Go heap.
//
// The bands are not arbitrary: each one was chosen so that the *non-heap* part
// of the process -- runtime metadata, goroutine stacks, the zstd decoder arena,
// the connection buffers -- still fits in what is left. See the comment on the
// constants above for the arithmetic.
func heapFraction(limit int64) float64 {
	switch {
	case limit >= 512<<20:
		return memFractionLarge
	case limit >= 256<<20:
		return memFractionNormal
	case limit >= 192<<20:
		return memFractionSmall
	case limit >= 128<<20:
		return memFractionTight
	default:
		return memFractionFloor
	}
}

// connCeilingFor sizes the accepted-connection ceiling against the same limit.
//
// Every accepted socket costs a goroutine (2 KiB stack, grows) plus two 4 KiB
// buffers, so the ceiling is really a memory setting wearing a concurrency name.
// 256 was chosen for a 256-512 MB box; on 128 MB that is ~4-6 MB of buffers plus
// the stacks, which is a quarter of what is left after the heap.
func connCeilingFor(limit int64) int {
	switch {
	case limit <= 0:
		return 256
	case limit >= 512<<20:
		return 512
	case limit >= 256<<20:
		return 256
	case limit >= 192<<20:
		return 192
	case limit >= 128<<20:
		// 128 MB is the tightest allocation a panel offers and the only one
		// where the non-heap side is the larger half: the decompressed core
		// image, the launcher and the per-connection buffers all sit outside
		// GOMEMLIMIT. 64 connections is ~1 MB of buffers plus the stacks.
		return 64
	default:
		return 48
	}
}

// tuneRuntime applies the container's quota to the Go runtime. Explicit
// environment variables always win, so an operator can override either one.
func tuneRuntime() {
	// --- memory ---
	limit := cgroupMemoryLimit()
	if os.Getenv("GOMEMLIMIT") == "" && limit > 0 {
		target := int64(float64(limit) * heapFraction(limit))
		// Below the floor there is nothing useful to reserve; let the default
		// stand rather than forcing the runtime into permanent GC.
		if target > minHeapTarget {
			debug.SetMemoryLimit(target)
		}
	}

	// Deliberately does NOT touch GOGC.
	//
	// Raising it to 200 was measured on this box: peak RSS 126 -> 166 MB and
	// throughput 16.8k -> 15.0k req/s, i.e. worse on both counts. The idea that
	// "GOMEMLIMIT caps RSS so a laxer GC is free" does not survive measurement
	// -- the extra live heap costs cache locality. GOMEMLIMIT alone is what
	// keeps the process inside the container.
	//
	// The other direction is worth it on a small box, though: the default
	// GOGC=100 lets the heap double between cycles, which GOMEMLIMIT then has to
	// fight. A tighter target trades throughput for never touching the limit at
	// all. Only below 128 MB, where the headroom is genuinely gone -- at 128 and
	// above the raised fractions leave room and a halved GC target is pure cost.
	if limit > 0 && limit < 128<<20 && os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}

	// --- connection ceiling ---
	//
	// rt0 reads CONN_LIMIT into app.connSem; when the environment did not set
	// one, adopt the value this function derived. Written as an environment
	// variable so the operator's own setting still wins by simply existing.
	if os.Getenv("CONN_LIMIT") == "" && limit > 0 {
		_ = os.Setenv("CONN_LIMIT", strconv.Itoa(connCeilingFor(limit)))
	}

	// --- CPU ---
	//
	// The quota is what the container may use; the host's core count is
	// irrelevant to it. Taking the quota directly, with no floor, is what makes
	// startup responsive again: a host given four cores was running the whole
	// init -- three inbounds, key generation, a self-signed certificate -- on
	// the two it had been handed by a floor meant for single-core allocations.
	//
	// An extra P on top of a single-core quota is still worth it, and only
	// there: one blocked goroutine (a syscall, a cgo call) would otherwise stall
	// the scheduler, and at a quota of one that is the whole machine.
	if os.Getenv("GOMAXPROCS") == "" {
		cores := cgroupCPUQuota()
		if cores <= 0 {
			cores = hostProcs()
		}
		if cores < 2 && cores > 0 {
			cores = 2
		}
		if cores > hostProcs() {
			cores = hostProcs()
		}
		if cores > 0 {
			setMaxProcs(cores)
		}
	}
}
func hostProcs() int {
	n := 1
	if v, ok := readFileTrim("/proc/cpuinfo"); ok {
		n = strings.Count(v, "processor\t:") + strings.Count(v, "processor :")
		if n < 1 {
			n = 1
		}
	}
	return n
}

func setMaxProcs(n int) { runtime.GOMAXPROCS(n) }

func main() {}
