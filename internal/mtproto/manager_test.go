package mtproto

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/op/go-logging"
)

func TestMain(m *testing.M) {
	logger.InitLogger(logging.INFO)
	os.Exit(m.Run())
}

func TestParseMetricLine(t *testing.T) {
	name, labels, val, err := parseMetricLine(`mtg_traffic{direction="to_client"} 12345`)
	if err != nil {
		t.Fatal(err)
	}
	if name != "mtg_traffic" {
		t.Fatalf("name=%q", name)
	}
	if labels["direction"] != "to_client" {
		t.Fatalf("labels=%v", labels)
	}
	if val != 12345 {
		t.Fatalf("val=%v", val)
	}

	name2, _, val2, err2 := parseMetricLine(`mtg_concurrency 7`)
	if err2 != nil {
		t.Fatal(err2)
	}
	if name2 != "mtg_concurrency" || val2 != 7 {
		t.Fatalf("got %q %v", name2, val2)
	}
}

func TestInstanceFromInbound(t *testing.T) {
	// Use a non-empty (but malformed) secret that gets healed by HealMtprotoSecret.
	ib := &model.Inbound{
		Id:       3,
		Tag:      "inbound-3",
		Listen:   "0.0.0.0",
		Port:     8443,
		Protocol: model.MTProto,
		Settings: `{"fakeTlsDomain":"example.com","secret":"ee_tooshort",` +
			`"debug":true,"proxyProtocolListener":true,"preferIp":"prefer-ipv4",` +
			`"domainFronting":{"ip":"127.0.0.1","port":9443,"proxyProtocol":true},` +
			`"routeThroughXray":true,"routeXrayPort":50000}`,
	}
	inst, ok := InstanceFromInbound(ib)
	if !ok {
		t.Fatal("expected a usable instance")
	}
	if len(inst.Secrets) != 1 || inst.Secrets[0].Secret == "" {
		t.Fatalf("secret should be healed to a non-empty value, got %+v", inst.Secrets)
	}
	if inst.Port != 8443 || inst.Id != 3 {
		t.Fatalf("bad instance %+v", inst)
	}
	if !inst.Debug || !inst.ProxyProtocolListener || inst.PreferIP != "prefer-ipv4" {
		t.Fatalf("scalar options not parsed: %+v", inst)
	}
	if inst.FrontingIP != "127.0.0.1" || inst.FrontingPort != 9443 || !inst.FrontingProxyProtocol {
		t.Fatalf("domain-fronting not parsed: %+v", inst)
	}
	if !inst.RouteThroughXray || inst.XrayRoutePort != 50000 {
		t.Fatalf("xray routing not parsed: %+v", inst)
	}

	if _, ok := InstanceFromInbound(&model.Inbound{Protocol: model.VLESS}); ok {
		t.Fatal("non-mtproto inbound should not produce an instance")
	}
}

// TestInstanceFromInbound_MultiSecret verifies that the mtg-multi "secrets"
// array format is parsed correctly and that a legacy single "secret" field
// is migrated into the array.
//
// Secrets must be well-formed FakeTLS secrets (ee + 32-hex middle + hex domain)
// so that HealMtprotoSecret's mtprotoSecretMiddle() recognises the middle and
// healing is a no-op, making exact equality checks meaningful.
func TestInstanceFromInbound_MultiSecret(t *testing.T) {
	// Well-formed secrets: "ee" + 32 hex chars (16-byte middle) + hex("example.com")
	secret1 := "ee" + strings.Repeat("a", 32) + "6578616d706c652e636f6d"
	secret2 := "ee" + strings.Repeat("b", 32) + "6578616d706c652e636f6d"

	// Multi-secret format
	ib := &model.Inbound{
		Id:       10,
		Tag:      "multi-10",
		Listen:   "0.0.0.0",
		Port:     1080,
		Protocol: model.MTProto,
		Settings: fmt.Sprintf(`{"secrets":["%s","%s"],"fakeTlsDomain":"example.com"}`, secret1, secret2),
	}
	inst, ok := InstanceFromInbound(ib)
	if !ok {
		t.Fatal("expected a usable instance")
	}
	if len(inst.Secrets) != 2 {
		t.Fatalf("expected 2 secrets, got %d", len(inst.Secrets))
	}
	if inst.Secrets[0].Secret != secret1 || inst.Secrets[1].Secret != secret2 {
		t.Fatalf("unexpected secrets: %+v", inst.Secrets)
	}

	// Legacy single-secret format is migrated
	legacySecret := "ee" + strings.Repeat("c", 32) + "6578616d706c652e636f6d"
	ib2 := &model.Inbound{
		Id:       11,
		Tag:      "legacy-11",
		Listen:   "0.0.0.0",
		Port:     1080,
		Protocol: model.MTProto,
		Settings: fmt.Sprintf(`{"secret":"%s","fakeTlsDomain":"example.com"}`, legacySecret),
	}
	inst2, ok2 := InstanceFromInbound(ib2)
	if !ok2 {
		t.Fatal("expected a usable instance for legacy format")
	}
	if len(inst2.Secrets) != 1 {
		t.Fatalf("expected 1 secret from legacy format, got %d", len(inst2.Secrets))
	}
	if inst2.Secrets[0].Secret == "" {
		t.Fatal("legacy secret should be healed to non-empty")
	}

	// Empty secrets array → not usable
	ib3 := &model.Inbound{
		Id:       12,
		Tag:      "empty-12",
		Listen:   "0.0.0.0",
		Port:     1080,
		Protocol: model.MTProto,
		Settings: `{"secrets":[],"fakeTlsDomain":"example.com"}`,
	}
	if _, ok := InstanceFromInbound(ib3); ok {
		t.Fatal("empty secrets array should not produce an instance")
	}
}

func TestRenderConfig(t *testing.T) {
	// A bare instance emits only the required keys and the prometheus block,
	// with no optional keys and no [domain-fronting] section.
	bare := renderConfig(Instance{Secrets: []SecretEntry{{Secret: "ee00"}}, Listen: "0.0.0.0", Port: 8443}, 5000, 0)
	for _, unwanted := range []string{"debug", "proxy-protocol-listener", "prefer-ip", "[domain-fronting]", "api-bind-to"} {
		if strings.Contains(bare, unwanted) {
			t.Fatalf("bare config should not contain %q:\n%s", unwanted, bare)
		}
	}
	if !strings.Contains(bare, `bind-to = "0.0.0.0:8443"`) {
		t.Fatalf("missing bind-to:\n%s", bare)
	}
	if !strings.Contains(bare, "[stats.prometheus]") || !strings.Contains(bare, "127.0.0.1:5000") {
		t.Fatalf("prometheus block must always be present:\n%s", bare)
	}
	if !strings.Contains(bare, "[secrets]") || !strings.Contains(bare, `mtproto-0-secret-1 = "ee00"`) {
		t.Fatalf("[secrets] section must be present with named key:\n%s", bare)
	}

	// A fully configured instance emits every option and the fronting section.
	full := renderConfig(Instance{
		Id: 5, Secrets: []SecretEntry{{Secret: "ee11"}}, Listen: "0.0.0.0", Port: 443,
		Debug: true, ProxyProtocolListener: true, PreferIP: "only-ipv6",
		FrontingIP: "127.0.0.1", FrontingPort: 9443, FrontingProxyProtocol: true,
	}, 6000, 9090)
	for _, want := range []string{
		"[secrets]",
		`mtproto-5-secret-1 = "ee11"`,
		"debug = true\n",
		"proxy-protocol-listener = true\n",
		`prefer-ip = "only-ipv6"`,
		"[domain-fronting]",
		`ip = "127.0.0.1"`,
		"port = 9443",
		"proxy-protocol = true\n",
		`api-bind-to = "127.0.0.1:9090"`,
	} {
		if !strings.Contains(full, want) {
			t.Fatalf("full config missing %q:\n%s", want, full)
		}
	}
	// TOML requires top-level keys before any [section] header.
	if strings.Index(full, "prefer-ip") > strings.Index(full, "[domain-fronting]") {
		t.Fatalf("top-level keys must precede the [domain-fronting] section:\n%s", full)
	}
	if strings.LastIndex(full, "[domain-fronting]") > strings.Index(full, "[stats.prometheus]") {
		t.Fatalf("[domain-fronting] must precede [stats.prometheus]:\n%s", full)
	}
	// api-bind-to must be a top-level key before any section.
	if idx := strings.Index(full, "api-bind-to"); idx > 0 {
		if idx > strings.Index(full, "[domain-fronting]") {
			t.Fatalf("api-bind-to must precede [domain-fronting]:\n%s", full)
		}
	}
}

// TestRenderConfigMultipleSecrets verifies that multiple secrets are emitted
// as a [secrets] TOML table with named keys in the correct order.
func TestRenderConfigMultipleSecrets(t *testing.T) {
	cfg := renderConfig(Instance{
		Id: 7,
		Secrets: []SecretEntry{
			{Secret: "ee1111", Label: "alice"},
			{Secret: "ee2222", Label: "bob"},
			{Secret: "ee3333"},
		},
		Listen: "0.0.0.0", Port: 443,
	}, 5000, 0)
	if !strings.Contains(cfg, "[secrets]") {
		t.Fatalf("[secrets] section missing:\n%s", cfg)
	}
	if !strings.Contains(cfg, `alice = "ee1111"`) {
		t.Fatalf("named secret 'alice' missing:\n%s", cfg)
	}
	if !strings.Contains(cfg, `bob = "ee2222"`) {
		t.Fatalf("named secret 'bob' missing:\n%s", cfg)
	}
	// The third secret has no label, so it should use the auto-generated key
	if !strings.Contains(cfg, `mtproto-7-secret-3 = "ee3333"`) {
		t.Fatalf("auto-keyed secret missing:\n%s", cfg)
	}
	// Verify the [secrets] section is the last section (after [stats.prometheus]).
	if strings.Index(cfg, "[secrets]") < strings.Index(cfg, "[stats.prometheus]") {
		t.Fatalf("[secrets] must be the last section (found before [stats.prometheus]):\n%s", cfg)
	}
}

func TestRenderConfigXrayEgress(t *testing.T) {
	// Routing through Xray emits a [network] proxies upstream pointing at the
	// loopback SOCKS bridge, before the prometheus block.
	routed := renderConfig(Instance{
		Secrets: []SecretEntry{{Secret: "ee22"}}, Listen: "0.0.0.0", Port: 443,
		RouteThroughXray: true, XrayRoutePort: 50000,
	}, 7000, 0)
	if !strings.Contains(routed, "[network]") ||
		!strings.Contains(routed, `proxies = ["socks5://127.0.0.1:50000"]`) {
		t.Fatalf("routed config must emit the SOCKS upstream:\n%s", routed)
	}
	if strings.Index(routed, "[network]") > strings.Index(routed, "[stats.prometheus]") {
		t.Fatalf("[network] must precede [stats.prometheus]:\n%s", routed)
	}

	// Without the flag (or without a port) the section is omitted.
	for _, inst := range []Instance{
		{Secrets: []SecretEntry{{Secret: "ee"}}, Listen: "0.0.0.0", Port: 443},
		{Secrets: []SecretEntry{{Secret: "ee"}}, Listen: "0.0.0.0", Port: 443, RouteThroughXray: true},
	} {
		if got := renderConfig(inst, 7000, 0); strings.Contains(got, "[network]") {
			t.Fatalf("unrouted config must omit [network]:\n%s", got)
		}
	}
}

func TestFingerprintReactsToOptions(t *testing.T) {
	base := Instance{Secrets: []SecretEntry{{Secret: "ee"}}, Listen: "0.0.0.0", Port: 443}
	for name, mutate := range map[string]func(*Instance){
		"debug":         func(i *Instance) { i.Debug = true },
		"listener":      func(i *Instance) { i.ProxyProtocolListener = true },
		"preferIp":      func(i *Instance) { i.PreferIP = "only-ipv4" },
		"frontingIP":    func(i *Instance) { i.FrontingIP = "127.0.0.1" },
		"frontingPort":  func(i *Instance) { i.FrontingPort = 9443 },
		"frontingProxy": func(i *Instance) { i.FrontingProxyProtocol = true },
		"routeXray":     func(i *Instance) { i.RouteThroughXray = true },
		"routeXrayPort": func(i *Instance) { i.XrayRoutePort = 50000 },
	} {
		changed := base
		mutate(&changed)
		if base.fingerprint() == changed.fingerprint() {
			t.Fatalf("fingerprint must change when %s changes", name)
		}
	}
}

// TestFingerprintReactsToSecretChanges verifies that adding, removing, or
// modifying secrets all produce different fingerprints, triggering a restart.
func TestFingerprintReactsToSecretChanges(t *testing.T) {
	one := Instance{Secrets: []SecretEntry{{Secret: "ee11"}}, Listen: "0.0.0.0", Port: 443}
	two := Instance{Secrets: []SecretEntry{{Secret: "ee11"}, {Secret: "ee22"}}, Listen: "0.0.0.0", Port: 443}
	twoModified := Instance{Secrets: []SecretEntry{{Secret: "ee11"}, {Secret: "ee33"}}, Listen: "0.0.0.0", Port: 443}

	if one.fingerprint() == two.fingerprint() {
		t.Fatal("adding a secret must change the fingerprint")
	}
	if one.fingerprint() == twoModified.fingerprint() {
		t.Fatal("modifying a secret must change the fingerprint")
	}
	if two.fingerprint() == twoModified.fingerprint() {
		t.Fatal("changing secret content must change the fingerprint")
	}
}

func TestLabelForSecret(t *testing.T) {
	inst := Instance{Id: 5, Secrets: []SecretEntry{
		{Secret: "s1", Label: "alice"},
		{Secret: "s2"},
		{Secret: "s3", Label: "bob"},
	}}
	// Explicit labels are preserved.
	if got := LabelForSecret(inst, 0); got != "alice" {
		t.Fatalf("explicit label: got %q, want %q", got, "alice")
	}
	// Blank label is auto-generated with inbound ID prefix.
	if got := LabelForSecret(inst, 1); got != "mtproto-5-secret-2" {
		t.Fatalf("auto label: got %q, want %q", got, "mtproto-5-secret-2")
	}
	if got := LabelForSecret(inst, 2); got != "bob" {
		t.Fatalf("explicit label: got %q, want %q", got, "bob")
	}
	// Out-of-range index also gets auto-generated.
	if got := LabelForSecret(inst, 99); got != "mtproto-5-secret-100" {
		t.Fatalf("oob label: got %q, want %q", got, "mtproto-5-secret-100")
	}
}

func TestRenderConfigApiBindTo(t *testing.T) {
	// When apiPort > 0, api-bind-to appears as a top-level key.
	cfg := renderConfig(Instance{
		Id: 3, Secrets: []SecretEntry{{Secret: "ee"}}, Listen: "0.0.0.0", Port: 443,
	}, 5000, 9090)
	if !strings.Contains(cfg, `api-bind-to = "127.0.0.1:9090"`) {
		t.Fatalf("api-bind-to missing:\n%s", cfg)
	}
	// Must appear before any [section].
	if idx := strings.Index(cfg, "api-bind-to"); idx > strings.Index(cfg, "[stats.prometheus]") {
		t.Fatalf("api-bind-to must precede [stats.prometheus]:\n%s", cfg)
	}

	// When apiPort is 0, api-bind-to is omitted.
	cfg2 := renderConfig(Instance{
		Id: 3, Secrets: []SecretEntry{{Secret: "ee"}}, Listen: "0.0.0.0", Port: 443,
	}, 5000, 0)
	if strings.Contains(cfg2, "api-bind-to") {
		t.Fatalf("api-bind-to must be omitted when apiPort is 0:\n%s", cfg2)
	}
}

func TestScrapeUserTraffic(t *testing.T) {
	// Mock mtg-multi Stats API returning two users.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stats" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(statsResponse{
			Users: map[string]UserTraffic{
				"alice": {BytesIn: 1000, BytesOut: 2000},
				"bob":   {BytesIn: 3000, BytesOut: 4000},
			},
		})
	}))
	defer srv.Close()

	// Extract port from the test server URL.
	var port int
	fmt.Sscanf(srv.URL, "http://127.0.0.1:%d", &port)

	users, ok := scrapeUserTraffic(port)
	if !ok {
		t.Fatal("expected ok=true")
	}
	if len(users) != 2 {
		t.Fatalf("expected 2 users, got %d", len(users))
	}
	if users["alice"].BytesIn != 1000 || users["alice"].BytesOut != 2000 {
		t.Fatalf("alice: got %+v", users["alice"])
	}
	if users["bob"].BytesIn != 3000 || users["bob"].BytesOut != 4000 {
		t.Fatalf("bob: got %+v", users["bob"])
	}
}

func TestScrapeUserTrafficEmpty(t *testing.T) {
	// Server returns empty users map.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(statsResponse{Users: map[string]UserTraffic{}})
	}))
	defer srv.Close()
	var port int
	fmt.Sscanf(srv.URL, "http://127.0.0.1:%d", &port)

	_, ok := scrapeUserTraffic(port)
	if ok {
		t.Fatal("empty users should return ok=false")
	}
}

func TestScrapeUserTrafficUnreachable(t *testing.T) {
	_, ok := scrapeUserTraffic(1) // port 1 is unlikely to be serving stats
	if ok {
		t.Fatal("unreachable port should return ok=false")
	}
}

func TestScrapeUserTrafficBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("not json"))
	}))
	defer srv.Close()
	var port int
	fmt.Sscanf(srv.URL, "http://127.0.0.1:%d", &port)

	_, ok := scrapeUserTraffic(port)
	if ok {
		t.Fatal("malformed JSON should return ok=false")
	}
}

func TestScrapeUserTrafficHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	var port int
	fmt.Sscanf(srv.URL, "http://127.0.0.1:%d", &port)

	_, ok := scrapeUserTraffic(port)
	if ok {
		t.Fatal("HTTP 500 should return ok=false")
	}
}

func TestUserTrafficDeltaComputation(t *testing.T) {
	// Simulate two scrapes and verify delta computation logic.
	users1 := map[string]UserTraffic{
		"alice": {BytesIn: 100, BytesOut: 200},
		"bob":   {BytesIn: 50, BytesOut: 60},
	}
	users2 := map[string]UserTraffic{
		"alice": {BytesIn: 150, BytesOut: 300},
		"bob":   {BytesIn: 50, BytesOut: 60},  // unchanged
		"carol": {BytesIn: 10, BytesOut: 20},   // new user
	}

	// Simulate first scrape (no baseline → no deltas).
	var userLastUp, userLastDown map[string]int64
	userHaveLast := false
	var deltas []ClientTrafficDelta

	// First scrape: set baseline, no deltas.
	newUp := make(map[string]int64)
	newDown := make(map[string]int64)
	for label, ut := range users1 {
		newUp[label] = ut.BytesIn
		newDown[label] = ut.BytesOut
		if userHaveLast {
			var du, dd int64
			if prev, exists := userLastUp[label]; exists {
				du = ut.BytesIn - prev
			}
			if prev, exists := userLastDown[label]; exists {
				dd = ut.BytesOut - prev
			}
			if du < 0 {
				du = 0
			}
			if dd < 0 {
				dd = 0
			}
			if du > 0 || dd > 0 {
				deltas = append(deltas, ClientTrafficDelta{InboundId: 1, Email: label, Up: du, Down: dd})
			}
		}
	}
	userLastUp = newUp
	userLastDown = newDown
	userHaveLast = true

	if len(deltas) != 0 {
		t.Fatalf("first scrape should produce 0 deltas, got %d", len(deltas))
	}

	// Second scrape: compute deltas.
	deltas = nil
	newUp = make(map[string]int64)
	newDown = make(map[string]int64)
	for label, ut := range users2 {
		newUp[label] = ut.BytesIn
		newDown[label] = ut.BytesOut
		if userHaveLast {
			var du, dd int64
			if prev, exists := userLastUp[label]; exists {
				du = ut.BytesIn - prev
			}
			if prev, exists := userLastDown[label]; exists {
				dd = ut.BytesOut - prev
			}
			if du < 0 {
				du = 0
			}
			if dd < 0 {
				dd = 0
			}
			if du > 0 || dd > 0 {
				deltas = append(deltas, ClientTrafficDelta{InboundId: 1, Email: label, Up: du, Down: dd})
			}
		}
	}

	if len(deltas) != 1 {
		t.Fatalf("second scrape: expected 1 delta (alice), got %d", len(deltas))
	}
	if deltas[0].Email != "alice" || deltas[0].Up != 50 || deltas[0].Down != 100 {
		t.Fatalf("alice delta: got %+v", deltas[0])
	}
	// bob is unchanged → no delta. carol is new → no delta (no previous baseline).

	// Simulate negative delta after restart (counter reset).
	userLastUp = map[string]int64{"alice": 150}
	userLastDown = map[string]int64{"alice": 300}
	// After restart, counter resets to 50.
	var du, dd int64
	curUp := int64(50)
	curDown := int64(80)
	if prev, exists := userLastUp["alice"]; exists {
		du = curUp - prev
	}
	if prev, exists := userLastDown["alice"]; exists {
		dd = curDown - prev
	}
	if du < 0 {
		du = 0
	}
	if dd < 0 {
		dd = 0
	}
	if du != 0 || dd != 0 {
		t.Fatalf("negative delta after restart: du=%d dd=%d (both should be 0)", du, dd)
	}
}

func TestValidateMtprotoLabelUniqueness(t *testing.T) {
	// All unique — no error.
	instances := []Instance{
		{Id: 1, Secrets: []SecretEntry{{Secret: "s1", Label: "alice"}, {Secret: "s2", Label: "bob"}}},
		{Id: 2, Secrets: []SecretEntry{{Secret: "s3"}, {Secret: "s4"}}},
	}
	if dup := ValidateMtprotoLabelUniqueness(instances); dup != "" {
		t.Fatalf("expected no duplicate, got %q", dup)
	}

	// Duplicate within same inbound — error.
	instances = []Instance{
		{Id: 1, Secrets: []SecretEntry{{Secret: "s1", Label: "alice"}, {Secret: "s2", Label: "alice"}}},
	}
	if dup := ValidateMtprotoLabelUniqueness(instances); dup == "" {
		t.Fatal("expected duplicate within same inbound")
	}

	// Same label across different inbounds — allowed (correct, intentional case).
	instances = []Instance{
		{Id: 1, Secrets: []SecretEntry{{Secret: "s1", Label: "shared"}}},
		{Id: 2, Secrets: []SecretEntry{{Secret: "s2", Label: "shared"}}},
	}
	if dup := ValidateMtprotoLabelUniqueness(instances); dup != "" {
		t.Fatalf("same label across inbounds should be allowed, got %q", dup)
	}

	// Auto-generated labels are always unique (different inbound IDs).
	instances = []Instance{
		{Id: 1, Secrets: []SecretEntry{{Secret: "s1"}}},
		{Id: 2, Secrets: []SecretEntry{{Secret: "s2"}}},
	}
	if dup := ValidateMtprotoLabelUniqueness(instances); dup != "" {
		t.Fatalf("auto-generated labels should be unique, got %q", dup)
	}

	// Empty instances — no error.
	if dup := ValidateMtprotoLabelUniqueness(nil); dup != "" {
		t.Fatalf("nil instances should be fine, got %q", dup)
	}
}
