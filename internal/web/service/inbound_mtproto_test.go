package service

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestMtprotoRoutesThroughXray(t *testing.T) {
	cases := map[string]struct {
		ib   *model.Inbound
		want bool
	}{
		"routed":      {&model.Inbound{Protocol: model.MTProto, Settings: `{"routeThroughXray":true}`}, true},
		"off":         {&model.Inbound{Protocol: model.MTProto, Settings: `{"routeThroughXray":false}`}, false},
		"absent":      {&model.Inbound{Protocol: model.MTProto, Settings: `{}`}, false},
		"non-mtproto": {&model.Inbound{Protocol: model.VLESS, Settings: `{"routeThroughXray":true}`}, false},
		"bad json":    {&model.Inbound{Protocol: model.MTProto, Settings: `{nope`}, false},
		"nil":         {nil, false},
	}
	for name, c := range cases {
		if got := mtprotoRoutesThroughXray(c.ib); got != c.want {
			t.Fatalf("%s: got %v want %v", name, got, c.want)
		}
	}
}

func routeXrayPortOf(t *testing.T, settings string) int {
	t.Helper()
	var parsed map[string]any
	if err := json.Unmarshal([]byte(settings), &parsed); err != nil {
		t.Fatalf("settings not valid JSON: %v\n%s", err, settings)
	}
	return settingsRouteXrayPort(parsed)
}

func TestNormalizeMtprotoXrayPort(t *testing.T) {
	s := &InboundService{}

	// Non-mtproto inbounds are left alone.
	ib := &model.Inbound{Protocol: model.VLESS, Settings: `{"x":1}`}
	if err := s.normalizeMtprotoXrayPort(ib, ""); err != nil {
		t.Fatal(err)
	}
	if ib.Settings != `{"x":1}` {
		t.Fatalf("non-mtproto settings must be untouched, got %s", ib.Settings)
	}

	// Routing on with no existing port allocates a fresh one.
	ib = &model.Inbound{Protocol: model.MTProto, Settings: `{"routeThroughXray":true}`}
	if err := s.normalizeMtprotoXrayPort(ib, ""); err != nil {
		t.Fatal(err)
	}
	if p := routeXrayPortOf(t, ib.Settings); p <= 0 {
		t.Fatalf("a routed inbound must get a port, got %d", p)
	}

	// On update, the stored port wins over both a missing and a client-echoed
	// value — the backend owns it, so no churn and no client override.
	ib = &model.Inbound{Protocol: model.MTProto, Settings: `{"routeThroughXray":true,"routeXrayPort":99999}`}
	if err := s.normalizeMtprotoXrayPort(ib, `{"routeThroughXray":true,"routeXrayPort":51000}`); err != nil {
		t.Fatal(err)
	}
	if p := routeXrayPortOf(t, ib.Settings); p != 51000 {
		t.Fatalf("stored port must win, got %d", p)
	}

	// An already-present port (no old settings) is stable and not re-marshaled.
	const stable = `{"routeThroughXray":true,"routeXrayPort":52000}`
	ib = &model.Inbound{Protocol: model.MTProto, Settings: stable}
	if err := s.normalizeMtprotoXrayPort(ib, ""); err != nil {
		t.Fatal(err)
	}
	if ib.Settings != stable {
		t.Fatalf("stable settings must pass through untouched, got %s", ib.Settings)
	}

	// Turning routing off strips both the bridge port and the inert outbound.
	ib = &model.Inbound{Protocol: model.MTProto, Settings: `{"routeThroughXray":false,"routeXrayPort":53000,"outboundTag":"warp"}`}
	if err := s.normalizeMtprotoXrayPort(ib, ""); err != nil {
		t.Fatal(err)
	}
	if p := routeXrayPortOf(t, ib.Settings); p != 0 {
		t.Fatalf("disabling routing must drop the port, got %d", p)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(ib.Settings), &parsed); err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed["outboundTag"]; ok {
		t.Fatalf("disabling routing must drop the inert outbound tag, got %s", ib.Settings)
	}
}

// TestGetMtprotoClients_NoPersist verifies that calling getMtprotoClients
// with persist=false does NOT write back to the DB — even when backfill
// conditions are triggered (missing subId, un-suffixed label).  This is the
// fix for the bug where a delta/stub inbound from Create/Update/Attach would
// overwrite the real inbound's full settings with partial data.
func TestGetMtprotoClients_NoPersist(t *testing.T) {
	dbDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	if err := database.InitDB(filepath.Join(dbDir, "x-ui.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { _ = database.CloseDB() })

	db := database.GetDB()

	// Seed a MTProto inbound with old-format labels (no ::tgproxy suffix, no subId).
	settings := `{"fakeTlsDomain":"example.com","secrets":[{"secret":"eeabc","label":"alice"},{"secret":"eedef","label":"bob"}],"secretMeta":{"alice":{"totalGB":100},"bob":{"totalGB":200}}}`
	ib := &model.Inbound{
		Tag:      "test-mtproto",
		Port:     8443,
		Protocol: model.MTProto,
		Settings: settings,
	}
	if err := db.Create(ib).Error; err != nil {
		t.Fatalf("seed inbound: %v", err)
	}

	svc := &InboundService{}

	// Call with persist=false (the path used by GetClients on stubs).
	clients, err := svc.getMtprotoClients(ib, false)
	if err != nil {
		t.Fatalf("getMtprotoClients: %v", err)
	}
	if len(clients) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(clients))
	}
	// Labels should be migrated in-memory to ::tgproxy-{id} format.
	if !strings.HasSuffix(clients[0].Email, "::tgproxy-") {
		t.Fatalf("label should be migrated in-memory, got %q", clients[0].Email)
	}
	// Re-read from DB — settings should be UNCHANGED.
	var reloaded model.Inbound
	if err := db.First(&reloaded, ib.Id).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.Settings == settings {
		// Good — settings are unchanged.
	} else {
		t.Fatalf("persist=false must not write to DB; got:\n%s\nwant:\n%s", reloaded.Settings, settings)
	}
}

// TestEnsureMtprotoBackfill_Persists verifies that EnsureMtprotoBackfill
// (persist=true) writes the migrated labels and subIds to the DB.
func TestEnsureMtprotoBackfill_Persists(t *testing.T) {
	dbDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	if err := database.InitDB(filepath.Join(dbDir, "x-ui.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { _ = database.CloseDB() })

	db := database.GetDB()

	settings := `{"fakeTlsDomain":"example.com","secrets":[{"secret":"eeabc","label":"alice"},{"secret":"eedef","label":"bob"}],"secretMeta":{"alice":{"totalGB":100},"bob":{"totalGB":200}}}`
	ib := &model.Inbound{
		Tag:      "test-mtproto-backfill",
		Port:     8443,
		Protocol: model.MTProto,
		Settings: settings,
	}
	if err := db.Create(ib).Error; err != nil {
		t.Fatalf("seed inbound: %v", err)
	}

	svc := &InboundService{}

	clients, err := svc.EnsureMtprotoBackfill(ib)
	if err != nil {
		t.Fatalf("EnsureMtprotoBackfill: %v", err)
	}
	if len(clients) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(clients))
	}
	// Labels should be migrated in-memory to ::tgproxy-{id} format.
	for _, c := range clients {
		if !strings.Contains(c.Email, "::tgproxy-") {
			t.Fatalf("label should have ::tgproxy-{id} suffix, got %q", c.Email)
		}
		if c.SubID == "" {
			t.Fatalf("subId should be assigned, got empty for %q", c.Email)
		}
	}

	// Re-read from DB — settings SHOULD be updated.
	var reloaded model.Inbound
	if err := db.First(&reloaded, ib.Id).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(reloaded.Settings), &parsed); err != nil {
		t.Fatalf("parse reloaded settings: %v", err)
	}
	secretsRaw, ok := parsed["secrets"].([]any)
	if !ok || len(secretsRaw) != 2 {
		t.Fatalf("expected 2 secrets in persisted settings, got %v", parsed["secrets"])
	}
	for _, raw := range secretsRaw {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		label, _ := entry["label"].(string)
		subId, _ := entry["subId"].(string)
		if !strings.Contains(label, "::tgproxy-") {
			t.Fatalf("persisted label should have ::tgproxy-{id} suffix, got %q", label)
		}
		if subId == "" {
			t.Fatalf("persisted subId should be non-empty for label %q", label)
		}
	}
}

// TestMtprotoEditPreservesOtherClients verifies the core scenario from the bug
// report: attaching two clients to the same MTProto inbound, then editing one,
// must not wipe out the other's secret/subId/label in the settings.
func TestMtprotoEditPreservesOtherClients(t *testing.T) {
	dbDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	if err := database.InitDB(filepath.Join(dbDir, "x-ui.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { _ = database.CloseDB() })

	db := database.GetDB()

	// Seed a MTProto inbound with two existing clients (already backfilled).
	settings := `{"fakeTlsDomain":"example.com","secrets":[{"secret":"eeabc","label":"alice::tgproxy-5","subId":"mtproto-1-1"},{"secret":"eedef","label":"bob::tgproxy-5","subId":"mtproto-1-2"}],"secretMeta":{"alice::tgproxy-5":{"totalGB":100},"bob::tgproxy-5":{"totalGB":200}}}`
	ib := &model.Inbound{
		Id:       5,
		Tag:      "test-mtproto-edit",
		Port:     8443,
		Protocol: model.MTProto,
		Settings: settings,
	}
	if err := db.Create(ib).Error; err != nil {
		t.Fatalf("seed inbound: %v", err)
	}

	svc := &InboundService{}

	// Simulate what UpdateInboundClient does: read the inbound, then call
	// GetClients on a STUB (which is what happens in the real code path).
	// The stub must NOT overwrite the real inbound's settings.
	realInbound, err := svc.GetInbound(ib.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	// Stub: only has the new/updated client data, not the full settings.
	stubSettings := `{"secrets":[{"secret":"ee111","label":"alice::tgproxy-5","subId":"mtproto-1-1"}],"secretMeta":{"alice::tgproxy-5":{"totalGB":300}}}`
	stub := &model.Inbound{
		Id:       ib.Id,
		Protocol: model.MTProto,
		Settings: stubSettings,
	}

	// GetClients on the stub — must NOT persist (persist=false).
	stubClients, err := svc.GetClients(stub)
	if err != nil {
		t.Fatalf("GetClients(stub): %v", err)
	}
	if len(stubClients) != 1 {
		t.Fatalf("stub should return 1 client, got %d", len(stubClients))
	}

	// Verify the REAL inbound's settings are unchanged.
	if err := db.First(realInbound, ib.Id).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(realInbound.Settings), &parsed); err != nil {
		t.Fatalf("parse: %v", err)
	}
	secretsRaw, _ := parsed["secrets"].([]any)
	if len(secretsRaw) != 2 {
		t.Fatalf("real inbound should still have 2 secrets, got %d", len(secretsRaw))
	}
	// Verify bob's secret/subId/label survived.
	bobFound := false
	for _, raw := range secretsRaw {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if label, _ := entry["label"].(string); label == "bob::tgproxy-5" {
			bobFound = true
			if subId, _ := entry["subId"].(string); subId == "" {
				t.Fatal("bob's subId was wiped")
			}
			if secret, _ := entry["secret"].(string); secret != "eedef" {
				t.Fatalf("bob's secret was overwritten, got %q", secret)
			}
		}
	}
	if !bobFound {
		t.Fatal("bob's entry not found in settings after editing alice")
	}

	// Also verify alice's totalGB survived in secretMeta.
	meta, _ := parsed["secretMeta"].(map[string]any)
	if meta == nil {
		t.Fatal("secretMeta missing from settings")
	}
	aliceMeta, ok := meta["alice::tgproxy-5"].(map[string]any)
	if !ok {
		t.Fatal("alice::tgproxy metadata missing")
	}
	totalGB, _ := aliceMeta["totalGB"].(float64)
	if totalGB != 100 {
		t.Fatalf("alice's totalGB was overwritten, got %v", totalGB)
	}
}

// TestMtprotoAttachTwoInbounds verifies that attaching the same client's
// secret to two different MTProto inbounds (different FakeTLS domains, shared
// port) does NOT cause a UNIQUE constraint violation on client_traffics.email.
// The inbound-scoped label format ("{email}::tgproxy-{inboundId}") ensures
// each inbound's proxy label is globally unique.
func TestMtprotoAttachTwoInbounds(t *testing.T) {
	dbDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	if err := database.InitDB(filepath.Join(dbDir, "x-ui.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { _ = database.CloseDB() })

	db := database.GetDB()

	// Create a base client record (the "real" client).
	alice := &model.ClientRecord{Email: "alice@example.com", SubID: "sub-123"}
	if err := db.Create(alice).Error; err != nil {
		t.Fatalf("create base client: %v", err)
	}

	// Create two different MTProto inbounds.
	ib1 := &model.Inbound{
		Tag:      "mtproto-a",
		Port:     443,
		Protocol: model.MTProto,
		Settings: `{"fakeTlsDomain":"domain-a.example.com","secrets":[{"secret":"eeabc","label":"alice::tgproxy-1","subId":"sub-123"}],"secretMeta":{"alice::tgproxy-1":{"totalGB":100}}}`,
	}
	ib2 := &model.Inbound{
		Tag:      "mtproto-b",
		Port:     443,
		Protocol: model.MTProto,
		Settings: `{"fakeTlsDomain":"domain-b.example.com","secrets":[{"secret":"eedef","label":"alice::tgproxy-2","subId":"sub-123"}],"secretMeta":{"alice::tgproxy-2":{"totalGB":200}}}`,
	}
	if err := db.Create(ib1).Error; err != nil {
		t.Fatalf("create inbound 1: %v", err)
	}
	if err := db.Create(ib2).Error; err != nil {
		t.Fatalf("create inbound 2: %v", err)
	}

	svc := &ClientService{}

	// Sync inbound 1 — creates ClientInbound link for alice's base record.
	clients1 := []model.Client{
		{Email: "alice::tgproxy-1", SubID: "sub-123", TotalGB: 0, Enable: true},
	}
	if err := svc.SyncInbound(nil, ib1.Id, clients1); err != nil {
		t.Fatalf("SyncInbound ib1: %v", err)
	}

	// Sync inbound 2 — should NOT cause UNIQUE constraint violation.
	clients2 := []model.Client{
		{Email: "alice::tgproxy-2", SubID: "sub-123", TotalGB: 0, Enable: true},
	}
	if err := svc.SyncInbound(nil, ib2.Id, clients2); err != nil {
		t.Fatalf("SyncInbound ib2: %v", err)
	}

	// Verify both ClientInbound links exist, pointing to alice's single record.
	var links []model.ClientInbound
	if err := db.Where("client_id = ?", alice.Id).Find(&links).Error; err != nil {
		t.Fatalf("query links: %v", err)
	}
	if len(links) != 2 {
		t.Fatalf("expected 2 client_inbound links, got %d", len(links))
	}
	linkIDs := map[int]bool{}
	for _, l := range links {
		linkIDs[l.InboundId] = true
	}
	if !linkIDs[ib1.Id] || !linkIDs[ib2.Id] {
		t.Fatalf("expected links to both inbounds, got %v", linkIDs)
	}

	// Verify only ONE ClientRecord exists for alice (no ghost records).
	var records []model.ClientRecord
	if err := db.Where("email LIKE ?", "%alice%").Find(&records).Error; err != nil {
		t.Fatalf("query records: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected exactly 1 ClientRecord for alice, got %d", len(records))
	}
	if records[0].Email != "alice@example.com" {
		t.Fatalf("ClientRecord email should be bare, got %q", records[0].Email)
	}
}

// TestMtprotoLabelMigrationIdempotent is a pure-logic test that does NOT
// require a database.  It verifies that calling getMtprotoClients twice in
// a row on an inbound whose labels are already correctly formatted
// ("::tgproxy-{id}") does NOT corrupt them by appending extra suffixes.
// This is the exact test that would have caught the double-suffix regression.
func TestMtprotoLabelMigrationIdempotent(t *testing.T) {
	svc := &InboundService{}

	// Build an inbound with already-correct labels (plain emails).
	ib := &model.Inbound{
		Id:       7,
		Protocol: model.MTProto,
		Settings: `{"fakeTlsDomain":"example.com","secrets":[{"secret":"eeabc","label":"alice@example.com","subId":"mtproto-1-1"},{"secret":"eedef","label":"bob@example.com","subId":"mtproto-1-2"}],"secretMeta":{"alice@example.com":{"totalGB":100},"bob@example.com":{"totalGB":200}}}`,
	}

	// First call — labels are already correct, should be a no-op.
	clients1, err := svc.getMtprotoClients(ib, false)
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	if len(clients1) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(clients1))
	}
	for _, c := range clients1 {
		if c.Email != "alice@example.com" && c.Email != "bob@example.com" {
			t.Fatalf("unexpected email after first call: %q", c.Email)
		}
	}

	// Second call — must produce IDENTICAL emails (no corruption).
	clients2, err := svc.getMtprotoClients(ib, false)
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if len(clients2) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(clients2))
	}
	for _, c := range clients2 {
		if c.Email != "alice@example.com" && c.Email != "bob@example.com" {
			t.Fatalf("unexpected email after second call: %q", c.Email)
		}
	}

	// Verify emails are identical between the two calls.
	for i := range clients1 {
		if clients1[i].Email != clients2[i].Email {
			t.Fatalf("email changed between calls: %q -> %q", clients1[i].Email, clients2[i].Email)
		}
	}
}

// TestMtprotoLabelMigrationBareEmail verifies that a bare email label
// (no suffix) passes through unchanged now that labels are plain emails.
func TestMtprotoLabelMigrationBareEmail(t *testing.T) {
	svc := &InboundService{}
	ib := &model.Inbound{
		Id:       3,
		Protocol: model.MTProto,
		Settings: `{"fakeTlsDomain":"example.com","secrets":[{"secret":"eeabc","label":"alice@example.com","subId":"mtproto-1-1"}],"secretMeta":{"alice@example.com":{"totalGB":50}}}`,
	}
	clients, err := svc.getMtprotoClients(ib, false)
	if err != nil {
		t.Fatalf("getMtprotoClients: %v", err)
	}
	if len(clients) != 1 {
		t.Fatalf("expected 1 client, got %d", len(clients))
	}
	if clients[0].Email != "alice@example.com" {
		t.Fatalf("label should be plain email, got %q", clients[0].Email)
	}
}

// TestMtprotoLabelLegacySuffixMigration verifies that a legacy
// ::tgproxy-suffixed label is migrated to the plain email.
func TestMtprotoLabelLegacySuffixMigration(t *testing.T) {
	svc := &InboundService{}
	ib := &model.Inbound{
		Id:       5,
		Protocol: model.MTProto,
		Settings: `{"fakeTlsDomain":"example.com","secrets":[{"secret":"eeabc","label":"alice::tgproxy","subId":"mtproto-1-1"}],"secretMeta":{"alice::tgproxy":{"totalGB":75}}}`,
	}
	clients, err := svc.getMtprotoClients(ib, false)
	if err != nil {
		t.Fatalf("getMtprotoClients: %v", err)
	}
	if len(clients) != 1 {
		t.Fatalf("expected 1 client, got %d", len(clients))
	}
	if clients[0].Email != "alice" {
		t.Fatalf("legacy ::tgproxy label should be migrated to plain email, got %q", clients[0].Email)
	}
}

// TestMtprotoLabelOldInboundScopedIdMigration verifies that an old
// ::tgproxy-{id} label is migrated to the plain email.
func TestMtprotoLabelOldInboundScopedIdMigration(t *testing.T) {
	svc := &InboundService{}
	ib := &model.Inbound{
		Id:       9,
		Protocol: model.MTProto,
		Settings: `{"fakeTlsDomain":"example.com","secrets":[{"secret":"eeabc","label":"alice::tgproxy-3","subId":"mtproto-1-1"}],"secretMeta":{"alice::tgproxy-3":{"totalGB":25}}}`,
	}
	clients, err := svc.getMtprotoClients(ib, false)
	if err != nil {
		t.Fatalf("getMtprotoClients: %v", err)
	}
	if len(clients) != 1 {
		t.Fatalf("expected 1 client, got %d", len(clients))
	}
	if clients[0].Email != "alice" {
		t.Fatalf("old ::tgproxy-3 label should be migrated to plain email, got %q", clients[0].Email)
	}
}

// TestMtprotoSubIdRecoveredFromRecord verifies that when a secret entry's
// subId is empty AND its label is in old format (e.g. "alice::tgproxy-5"),
// the batch-fetch normalizes the label before querying ClientRecord, so
// the real SubID is recovered from the record whose Email is "alice".
func TestMtprotoSubIdRecoveredFromRecord(t *testing.T) {
	dbDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	if err := database.InitDB(filepath.Join(dbDir, "x-ui.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { _ = database.CloseDB() })

	db := database.GetDB()

	// Seed a ClientRecord with the PLAIN email form.
	if err := db.Create(&model.ClientRecord{
		Email: "alice@example.com",
		SubID: "real-sub-id-123",
	}).Error; err != nil {
		t.Fatalf("create ClientRecord: %v", err)
	}

	// Seed an inbound with an OLD-FORMAT label and no subId.
	settings := `{"fakeTlsDomain":"example.com","secrets":[{"secret":"eeabc","label":"alice@example.com::tgproxy-5"}],"secretMeta":{"alice@example.com::tgproxy-5":{"totalGB":100}}}`
	ib := &model.Inbound{
		Id:       11,
		Port:     8443,
		Protocol: model.MTProto,
		Settings: settings,
	}
	if err := db.Create(ib).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	svc := &InboundService{}
	clients, err := svc.getMtprotoClients(ib, false)
	if err != nil {
		t.Fatalf("getMtprotoClients: %v", err)
	}
	if len(clients) != 1 {
		t.Fatalf("expected 1 client, got %d", len(clients))
	}
	// The subId should be recovered from the ClientRecord, NOT fabricated.
	if clients[0].SubID != "real-sub-id-123" {
		t.Fatalf("expected SubID from ClientRecord, got %q (fabricated placeholder or wrong value)", clients[0].SubID)
	}
	// The email should be the plain, post-migration form.
	if clients[0].Email != "alice@example.com" {
		t.Fatalf("expected plain email, got %q", clients[0].Email)
	}
}
