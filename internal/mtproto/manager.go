package mtproto

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

// SecretEntry represents a single secret/user in a multi-secret mtg config.
type SecretEntry struct {
	Secret string
	Label  string // optional user identifier; auto-generated when blank
	SubID  string // subscription id carried through from the ClientRecord
}

// UserTraffic holds cumulative per-user byte counters from mtg-multi's Stats API.
type UserTraffic struct {
	BytesIn  int64 `json:"bytes_in"`
	BytesOut int64 `json:"bytes_out"`
}

type statsResponse struct {
	Users map[string]UserTraffic `json:"users"`
}

// ClientTrafficDelta is a per-label traffic delta from the Stats API,
// ready to be passed to AddTraffic as a *xray.ClientTraffic.
type ClientTrafficDelta struct {
	InboundId int
	Email     string // the label used as ClientTraffic.Email
	Up        int64
	Down      int64
}

// LabelForSecret returns the label used for a secret in the TOML [secrets]
// table and as the ClientTraffic.Email. When the SecretEntry has an explicit
// Label it is used directly; otherwise a deterministic label is generated
// from the inbound ID and secret index to guarantee global uniqueness.
func LabelForSecret(inst Instance, i int) string {
	if i < len(inst.Secrets) && inst.Secrets[i].Label != "" {
		return inst.Secrets[i].Label
	}
	return fmt.Sprintf("mtproto-%d-secret-%d", inst.Id, i+1)
}

// ValidateMtprotoLabelUniqueness checks that no two secrets within the SAME
// inbound share the same label — a genuine data-corruption case that would
// cause one secret's traffic to overwrite the other's.  The same label
// appearing across DIFFERENT inbounds is now the correct, intentional case
// (identical to a VLESS client attached to multiple inbounds), and is allowed.
func ValidateMtprotoLabelUniqueness(instances []Instance) string {
	for _, inst := range instances {
		seen := make(map[string]struct{}, len(inst.Secrets))
		for i := range inst.Secrets {
			label := LabelForSecret(inst, i)
			if _, exists := seen[label]; exists {
				return fmt.Sprintf("duplicate label %q within inbound %d", label, inst.Id)
			}
			seen[label] = struct{}{}
		}
	}
	return ""
}

// Instance is the desired runtime configuration of one mtproto inbound.
type Instance struct {
	Id     int
	Tag    string
	Listen string
	Port   int

	// Secrets holds one or more FakeTLS secrets for this inbound.
	// mtg-multi supports multiple secrets per process, allowing
	// multiple Telegram clients to share a single inbound.
	Secrets []SecretEntry

	// Optional mtg tuning; each is omitted from the generated TOML when
	// zero-valued so mtg falls back to its own defaults.
	Debug                 bool
	ProxyProtocolListener bool
	PreferIP              string
	FrontingIP            string
	FrontingPort          int
	FrontingProxyProtocol bool

	// When RouteThroughXray is set, mtg dials Telegram through the loopback
	// SOCKS bridge the panel injects into the Xray config at XrayRoutePort, so
	// the egress obeys the core's routing rules instead of going out directly.
	RouteThroughXray bool
	XrayRoutePort    int
}

func (inst Instance) bindTo() string {
	listen := inst.Listen
	if listen == "" {
		listen = "0.0.0.0"
	}
	return fmt.Sprintf("%s:%d", listen, inst.Port)
}

// fingerprint changes whenever any value that ends up in the generated TOML
// changes, so ensureLocked restarts mtg when the operator edits a setting.
func (inst Instance) fingerprint() string {
	parts := []string{
		inst.bindTo(),
		strconv.FormatBool(inst.Debug),
		strconv.FormatBool(inst.ProxyProtocolListener),
		inst.PreferIP,
		inst.FrontingIP,
		strconv.Itoa(inst.FrontingPort),
		strconv.FormatBool(inst.FrontingProxyProtocol),
		strconv.FormatBool(inst.RouteThroughXray),
		strconv.Itoa(inst.XrayRoutePort),
	}
	// Include all secrets so fingerprint changes when any secret is
	// added, removed, or modified.
	for _, s := range inst.Secrets {
		parts = append(parts, s.Secret, s.Label)
	}
	return strings.Join(parts, "|")
}

// Traffic is a per-inbound traffic delta scraped from an mtg metrics endpoint.
type Traffic struct {
	Tag  string
	Up   int64
	Down int64
}

type managed struct {
	proc        *Process
	id          int // inbound ID
	tag         string
	fingerprint string
	metricsPort int
	apiPort     int     // port for mtg-multi Stats API (/stats)
	labels      []string // current labels for this inbound's secrets
	lastUp      int64
	lastDown    int64
	haveLast    bool
	// Per-user cumulative tracking from the Stats API.
	userLastUp   map[string]int64
	userLastDown map[string]int64
	userHaveLast bool
	// Health tracking: consecutive failed probes.  A hung-but-alive
	// process reports IsRunning()==true but its metrics endpoint becomes
	// unreachable.  After consecutiveProbeFailures reaches the threshold
	// the process is restarted even when fingerprint hasn't changed.
	consecutiveProbeFailures int
}

// probeHealthThreshold is the number of consecutive failed health probes
// required before a hung-but-alive mtg process is restarted.  A single
// transient scrape hiccup should not trigger a restart; only a sustained
// failure (3 consecutive ticks, each ~10s apart) indicates a real hang.
const probeHealthThreshold = 3

// Manager owns the set of running mtg processes keyed by inbound id.
type Manager struct {
	mu    sync.Mutex
	procs map[int]*managed
	// swept records that the one-time startup cleanup of orphaned mtg
	// processes (survivors of a previous x-ui run) has already run.
	swept bool
}

var (
	managerOnce sync.Once
	manager     *Manager
)

// GetManager returns the process-wide mtg manager singleton.
func GetManager() *Manager {
	managerOnce.Do(func() {
		manager = &Manager{procs: map[int]*managed{}}
	})
	return manager
}

// InstanceFromInbound derives a desired Instance from an mtproto inbound,
// healing the FakeTLS secret so it always matches the configured domain.
// Returns false when the inbound is not a usable mtproto inbound.
func InstanceFromInbound(ib *model.Inbound) (Instance, bool) {
	if ib == nil || ib.Protocol != model.MTProto {
		return Instance{}, false
	}
	settings := ib.Settings
	if healed, ok := model.HealMtprotoSecret(settings); ok {
		settings = healed
	}
	var parsed struct {
		Secret                string `json:"secret"`
		Secrets               []any  `json:"secrets"`
		Debug                 bool   `json:"debug"`
		ProxyProtocolListener bool   `json:"proxyProtocolListener"`
		PreferIP              string `json:"preferIp"`
		DomainFronting        struct {
			IP            string `json:"ip"`
			Port          int    `json:"port"`
			ProxyProtocol bool   `json:"proxyProtocol"`
		} `json:"domainFronting"`
		RouteThroughXray bool `json:"routeThroughXray"`
		RouteXrayPort    int  `json:"routeXrayPort"`
	}
	if err := json.Unmarshal([]byte(settings), &parsed); err != nil {
		return Instance{}, false
	}
	// Build secrets list: prefer the "secrets" slice (mtg-multi format),
	// fall back to the legacy single "secret" field for backward compat.
	// Each entry may be a bare string (legacy) or an object {"secret": "...", "label": "..."}.
	var secrets []SecretEntry
	if len(parsed.Secrets) > 0 {
		for _, raw := range parsed.Secrets {
			switch entry := raw.(type) {
			case map[string]any:
				s, _ := entry["secret"].(string)
				l, _ := entry["label"].(string)
				sid, _ := entry["subId"].(string)
				if s != "" {
					secrets = append(secrets, SecretEntry{Secret: s, Label: l, SubID: sid})
				}
			case string:
				if entry != "" {
					secrets = append(secrets, SecretEntry{Secret: entry})
				}
			}
		}
	} else if parsed.Secret != "" {
		secrets = []SecretEntry{{Secret: parsed.Secret}}
	}
	if len(secrets) == 0 {
		return Instance{}, false
	}
	// For shared-port inbounds, mtg-multi must bind to the internal loopback
	// address/port that nginx forwards to (ib.ListenPort), not the public
	// ib.Listen/ib.Port which nginx occupies.  For non-shared inbounds,
	// bind directly to the public address/port as before.
	listen := ib.Listen
	port := ib.Port
	if ib.SharedPort && ib.ListenPort > 0 {
		listen = "127.0.0.1"
		port = ib.ListenPort
	}
	return Instance{
		Id:                    ib.Id,
		Tag:                   ib.Tag,
		Listen:                listen,
		Port:                  port,
		Secrets:               secrets,
		Debug:                 parsed.Debug,
		ProxyProtocolListener: parsed.ProxyProtocolListener,
		PreferIP:              parsed.PreferIP,
		FrontingIP:            parsed.DomainFronting.IP,
		FrontingPort:          parsed.DomainFronting.Port,
		FrontingProxyProtocol: parsed.DomainFronting.ProxyProtocol,
		RouteThroughXray:      parsed.RouteThroughXray,
		XrayRoutePort:         parsed.RouteXrayPort,
	}, true
}

// Ensure starts the mtg process for an instance, or restarts it when its
// configuration changed. A no-op when the desired process is already running.
func (m *Manager) Ensure(inst Instance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepOrphansLocked()
	return m.ensureLocked(inst)
}

// sweepOrphansLocked kills mtg processes left running by a previous x-ui run,
// exactly once per process lifetime and before any of our own mtg are started.
// Because x-ui owns every mtg process, anything alive at this point is an orphan
// that would otherwise keep holding an inbound port with a stale secret.
func (m *Manager) sweepOrphansLocked() {
	if m.swept {
		return
	}
	m.swept = true
	if n := killStrayMtgProcesses(GetBinaryPath()); n > 0 {
		logger.Warningf("mtproto: terminated %d orphaned mtg process(es) from a previous run", n)
	}
}

func (m *Manager) ensureLocked(inst Instance) error {
	fp := inst.fingerprint()
	if cur, ok := m.procs[inst.Id]; ok {
		if cur.fingerprint == fp && cur.proc.IsRunning() {
			cur.tag = inst.Tag
			return nil
		}
		cur.proc.Stop()
		delete(m.procs, inst.Id)
	}
	metricsPort, err := FreeLocalPort()
	if err != nil {
		return err
	}
	apiPort, err := FreeLocalPort()
	if err != nil {
		return err
	}
	cfgPath := configPathForID(inst.Id)
	if err := writeConfig(cfgPath, inst, metricsPort, apiPort); err != nil {
		return err
	}
	proc := newProcess(cfgPath, fmt.Sprintf("inbound %d", inst.Id))
	if err := proc.Start(); err != nil {
		return err
	}
	labels := make([]string, len(inst.Secrets))
	for i := range inst.Secrets {
		labels[i] = LabelForSecret(inst, i)
	}
	m.procs[inst.Id] = &managed{
		proc:        proc,
		id:          inst.Id,
		tag:         inst.Tag,
		fingerprint: fp,
		metricsPort: metricsPort,
		apiPort:     apiPort,
		labels:      labels,
	}
	logger.Infof("mtproto: started mtg for inbound %d on %s", inst.Id, inst.bindTo())
	return nil
}

// Remove stops and forgets the mtg process for an inbound id.
func (m *Manager) Remove(id int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, ok := m.procs[id]; ok {
		cur.proc.Stop()
		delete(m.procs, id)
		_ = os.Remove(configPathForID(id))
		logger.Infof("mtproto: stopped mtg for inbound %d", id)
	}
}

// Reconcile drives the running set toward the desired instances: it stops
// processes that are no longer wanted and (re)starts the rest. Used at boot
// and periodically to recover from crashes.  It also probes each running
// process's health (metrics endpoint) and restarts hung-but-alive processes
// that have failed consecutive probes beyond the threshold.
func (m *Manager) Reconcile(desired []Instance) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepOrphansLocked()
	want := make(map[int]struct{}, len(desired))
	for _, inst := range desired {
		want[inst.Id] = struct{}{}
	}

	// Health-check: probe each running process's metrics endpoint.
	// A hung-but-alive process is still reported as IsRunning()==true
	// but its HTTP server is unresponsive.  After enough consecutive
	// failures, mark it for restart by deleting from procs so
	// ensureLocked below treats it as missing.
	for id, cur := range m.procs {
		if cur.proc == nil || !cur.proc.IsRunning() {
			continue
		}
		// Quick probe: try to connect to the metrics port.
		probeOK := probeHealth(cur.metricsPort)
		if probeOK {
			cur.consecutiveProbeFailures = 0
		} else {
			cur.consecutiveProbeFailures++
			if cur.consecutiveProbeFailures >= probeHealthThreshold {
				logger.Warningf("mtproto: process for inbound %d unresponsive after %d consecutive probes, restarting", id, cur.consecutiveProbeFailures)
				if stopErr := cur.proc.Stop(); stopErr != nil {
					logger.Warningf("mtproto: failed to stop hung process for inbound %d: %v — new process may fail to bind", id, stopErr)
				}
				delete(m.procs, id)
				_ = os.Remove(configPathForID(id))
			}
		}
	}

	for id, cur := range m.procs {
		if _, ok := want[id]; !ok {
			cur.proc.Stop()
			delete(m.procs, id)
			_ = os.Remove(configPathForID(id))
		}
	}
	for _, inst := range desired {
		if err := m.ensureLocked(inst); err != nil {
			logger.Warningf("mtproto: reconcile failed for inbound %d: %v", inst.Id, err)
		}
	}
}

// probeHealth does a lightweight TCP connect to the mtg metrics port to check
// whether the process is still responsive.  A hung process typically fails to
// accept new connections, so this is a fast, reliable liveness indicator.
func probeHealth(metricsPort int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", metricsPort), 3*time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// StopAll stops every managed mtg process. Called on panel shutdown.
func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, cur := range m.procs {
		_ = cur.proc.Stop()
		_ = os.Remove(configPathForID(id))
		delete(m.procs, id)
	}
}

// CollectTraffic scrapes each running mtg process's Prometheus metrics and
// Stats API, returning aggregate byte deltas and per-label byte deltas since
// the previous scrape. Both slices may be nil/empty independently.
func (m *Manager) CollectTraffic() ([]Traffic, []ClientTrafficDelta) {
	// Snapshot the state we need under the lock, then release before doing
	// network I/O so that Ensure/Reconcile/Remove are not blocked.
	type snap struct {
		id           int
		metricsPort  int
		apiPort      int
		tag          string
		haveLast     bool
		lastUp       int64
		lastDown     int64
		userHaveLast bool
		userLastUp   map[string]int64
		userLastDown map[string]int64
	}
	m.mu.Lock()
	snaps := make([]snap, 0, len(m.procs))
	for id, cur := range m.procs {
		if cur.proc == nil || !cur.proc.IsRunning() {
			continue
		}
		// Deep-copy per-user maps so we can release the lock.
		uUp := make(map[string]int64, len(cur.userLastUp))
		for k, v := range cur.userLastUp {
			uUp[k] = v
		}
		uDown := make(map[string]int64, len(cur.userLastDown))
		for k, v := range cur.userLastDown {
			uDown[k] = v
		}
		snaps = append(snaps, snap{
			id:           id,
			metricsPort:  cur.metricsPort,
			apiPort:      cur.apiPort,
			tag:          cur.tag,
			haveLast:     cur.haveLast,
			lastUp:       cur.lastUp,
			lastDown:     cur.lastDown,
			userHaveLast: cur.userHaveLast,
			userLastUp:   uUp,
			userLastDown: uDown,
		})
	}
	m.mu.Unlock()

	out := make([]Traffic, 0, len(snaps))
	var clientDeltas []ClientTrafficDelta
	for _, s := range snaps {
		// --- aggregate traffic from Prometheus (existing) ---
		up, down, ok := scrapeTraffic(s.metricsPort)
		if ok {
			var du, dd int64
			if s.haveLast {
				du = up - s.lastUp
				dd = down - s.lastDown
				if du < 0 {
					du = 0
				}
				if dd < 0 {
					dd = 0
				}
			}

			// Re-acquire lock to persist the new baseline, but only if the entry
			// still exists (it may have been removed during the scrape).
			m.mu.Lock()
			if cur, ok := m.procs[s.id]; ok {
				cur.lastUp = up
				cur.lastDown = down
				cur.haveLast = true
			}
			m.mu.Unlock()

			if s.haveLast && (du > 0 || dd > 0) {
				out = append(out, Traffic{Tag: s.tag, Up: du, Down: dd})
			}
		}

		// --- per-user traffic from mtg-multi Stats API (new) ---
		if s.apiPort > 0 {
			users, uok := scrapeUserTraffic(s.apiPort)
			if uok {
				newUp := make(map[string]int64, len(users))
				newDown := make(map[string]int64, len(users))
				for label, ut := range users {
					newUp[label] = ut.BytesIn
					newDown[label] = ut.BytesOut
					if s.userHaveLast {
						var du, dd int64
						if prev, exists := s.userLastUp[label]; exists {
							du = ut.BytesIn - prev
						}
						if prev, exists := s.userLastDown[label]; exists {
							dd = ut.BytesOut - prev
						}
						if du < 0 {
							du = 0
						}
						if dd < 0 {
							dd = 0
						}
						if du > 0 || dd > 0 {
							clientDeltas = append(clientDeltas, ClientTrafficDelta{
								InboundId: s.id,
								Email:     label,
								Up:        du,
								Down:      dd,
							})
						}
					}
				}
				m.mu.Lock()
				if cur, ok := m.procs[s.id]; ok {
					cur.userLastUp = newUp
					cur.userLastDown = newDown
					cur.userHaveLast = true
				}
				m.mu.Unlock()
			}
		}
	}
	return out, clientDeltas
}

// ActiveLabels returns the labels currently configured for each running
// inbound, keyed by inbound id. Used by mtproto_job to sync ClientTraffic
// rows when secrets are added or removed.
func (m *Manager) ActiveLabels() map[int][]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make(map[int][]string, len(m.procs))
	for id, cur := range m.procs {
		labels := make([]string, len(cur.labels))
		copy(labels, cur.labels)
		result[id] = labels
	}
	return result
}

// FreeLocalPort asks the OS for an unused loopback TCP port. It is used both
// for mtg's metrics endpoint and to allocate the per-inbound SOCKS egress
// bridge port persisted into mtproto inbound settings.
func FreeLocalPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// renderConfig builds the mtg-multi TOML for an instance. Top-level keys must
// precede any [section] header in TOML, so the layout is: required scalar keys,
// then the optional scalar tuning, then [domain-fronting], and finally
// [stats.prometheus] — which x-ui always emits and scrapes for traffic (see
// scrapeTraffic).
//
// mtg-multi uses a [secrets] TOML table where each key is a user name and
// the value is the FakeTLS secret:
//
//	[secrets]
//	alice = "ee367a189aee18fa31c190054efd4a8e..."
//	bob   = "ee0123456789abcdef0123456789abcd..."
//
// The [secrets] section MUST be the last section in the global scope (TOML
// spec: all keys after a [section] become part of that table). If a SecretEntry
// has a Label, it is used as the key; otherwise a generated key "secret-1",
// "secret-2", etc. is used.
func renderConfig(inst Instance, metricsPort int, apiPort int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "bind-to = %q\n", inst.bindTo())
	if apiPort > 0 {
		fmt.Fprintf(&b, "api-bind-to = \"127.0.0.1:%d\"\n", apiPort)
	}
	if inst.Debug {
		b.WriteString("debug = true\n")
	}
	if inst.ProxyProtocolListener {
		b.WriteString("proxy-protocol-listener = true\n")
	}
	if inst.PreferIP != "" {
		fmt.Fprintf(&b, "prefer-ip = %q\n", inst.PreferIP)
	}
	if inst.FrontingIP != "" || inst.FrontingPort > 0 || inst.FrontingProxyProtocol {
		b.WriteString("\n[domain-fronting]\n")
		if inst.FrontingIP != "" {
			fmt.Fprintf(&b, "ip = %q\n", inst.FrontingIP)
		}
		if inst.FrontingPort > 0 {
			fmt.Fprintf(&b, "port = %d\n", inst.FrontingPort)
		}
		if inst.FrontingProxyProtocol {
			b.WriteString("proxy-protocol = true\n")
		}
	}
	// When the inbound opts into Xray routing, mtg reaches Telegram through the
	// loopback SOCKS bridge the panel injects into the running Xray config. mtg
	// only supports SOCKS5 upstreams, which is exactly what the bridge exposes.
	if inst.RouteThroughXray && inst.XrayRoutePort > 0 {
		fmt.Fprintf(&b, "\n[network]\nproxies = [\"socks5://127.0.0.1:%d\"]\n", inst.XrayRoutePort)
	}
	fmt.Fprintf(&b, "\n[stats.prometheus]\nenabled = true\nbind-to = \"127.0.0.1:%d\"\nhttp-path = \"/metrics\"\nmetric-prefix = \"mtg\"\n", metricsPort)

	// [secrets] MUST be the last section in the global scope per TOML spec.
	b.WriteString("\n[secrets]\n")
	for i, s := range inst.Secrets {
		fmt.Fprintf(&b, "%s = %q\n", LabelForSecret(inst, i), s.Secret)
	}

	return b.String()
}

func writeConfig(path string, inst Instance, metricsPort int, apiPort int) error {
	if err := os.MkdirAll(configDir(), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(renderConfig(inst, metricsPort, apiPort)), 0o640)
}

// scrapeTraffic reads the mtg Prometheus metrics endpoint and sums byte
// counters by direction. mtg exposes a traffic counter labelled with a
// direction; "to_telegram" is treated as upload and "to_client" as download.
// Best-effort: an unreachable endpoint or unrecognised format yields ok=false.
func scrapeTraffic(port int) (up int64, down int64, ok bool) {
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/metrics", port))
	if err != nil {
		return 0, 0, false
	}
	defer resp.Body.Close()
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	found := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' || !strings.Contains(line, "traffic") {
			continue
		}
		name, labels, value, perr := parseMetricLine(line)
		if perr != nil || !strings.HasPrefix(name, "mtg") {
			continue
		}
		switch labels["direction"] {
		case "to_telegram", "egress", "up":
			up += int64(value)
		case "to_client", "ingress", "down":
			down += int64(value)
		default:
			down += int64(value)
		}
		found = true
	}
	if err := scanner.Err(); err != nil {
		logger.Debug("mtproto: metrics scan error:", err)
	}
	return up, down, found
}

func parseMetricLine(line string) (name string, labels map[string]string, value float64, err error) {
	labels = map[string]string{}
	rest := line
	if brace := strings.IndexByte(line, '{'); brace >= 0 {
		name = line[:brace]
		end := strings.IndexByte(line, '}')
		if end < brace {
			return "", nil, 0, fmt.Errorf("malformed metric line")
		}
		for _, kv := range strings.Split(line[brace+1:end], ",") {
			eq := strings.IndexByte(kv, '=')
			if eq < 0 {
				continue
			}
			labels[strings.TrimSpace(kv[:eq])] = strings.Trim(strings.TrimSpace(kv[eq+1:]), `"`)
		}
		rest = strings.TrimSpace(line[end+1:])
	} else {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return "", nil, 0, fmt.Errorf("malformed metric line")
		}
		name = fields[0]
		rest = fields[1]
	}
	valFields := strings.Fields(rest)
	if len(valFields) == 0 {
		return "", nil, 0, fmt.Errorf("missing metric value")
	}
	value, err = strconv.ParseFloat(valFields[0], 64)
	if err != nil {
		return "", nil, 0, err
	}
	return name, labels, value, nil
}

// scrapeUserTraffic hits the mtg-multi Stats API endpoint and returns per-label
// cumulative byte counters. Best-effort: an unreachable endpoint or malformed
// response yields ok=false with no error propagation.
func scrapeUserTraffic(port int) (map[string]UserTraffic, bool) {
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/stats", port))
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	var sr statsResponse
	if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		logger.Debug("mtproto: stats API decode error:", err)
		return nil, false
	}
	if len(sr.Users) == 0 {
		return nil, false
	}
	return sr.Users, true
}
