package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

// changing an inbound's port must re-derive an auto-generated tag, both in
// the persisted row and in the value returned to the caller (the API
// response the UI renders). The UI round-trips the old tag in a hidden
// field, so the update arrives carrying the stale tag.
func TestUpdateInbound_RegeneratesAutoTagOnPortChange(t *testing.T) {
	setupConflictDB(t)
	seedInboundConflict(t, "in-22435-tcp", "0.0.0.0", 22435, model.VLESS, `{"network":"tcp"}`, `{"clients":[]}`)

	var existing model.Inbound
	if err := database.GetDB().Where("tag = ?", "in-22435-tcp").First(&existing).Error; err != nil {
		t.Fatalf("read seeded row: %v", err)
	}

	svc := &InboundService{}
	update := existing
	update.Port = 33000
	update.Tag = "in-22435-tcp"
	got, _, err := svc.UpdateInbound(&update, true)
	if err != nil {
		t.Fatalf("UpdateInbound: %v", err)
	}

	var reloaded model.Inbound
	if err := database.GetDB().First(&reloaded, existing.Id).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.Tag != "in-33000-tcp" {
		t.Fatalf("persisted tag = %q, want in-33000-tcp", reloaded.Tag)
	}
	if got.Tag != "in-33000-tcp" {
		t.Fatalf("returned tag = %q, want in-33000-tcp", got.Tag)
	}
}

// a node-scoped inbound (tag carries the "n1-" prefix) must keep that prefix
// when its port changes, even if the caller omits nodeId in the update body —
// the node can't be migrated, so the stored NodeID drives the tag. The runtime
// manager isn't wired in unit tests, so UpdateInbound returns a runtime error
// for node inbounds before persisting; we assert on the tag it computed (set on
// the returned object) which is what the save would use.
func TestUpdateInbound_NodeTagKeepsPrefixWhenNodeIdOmitted(t *testing.T) {
	setupConflictDB(t)
	seedInboundConflictNode(t, "n1-in-443-tcp", "0.0.0.0", 443, model.VLESS, `{"network":"tcp"}`, `{"clients":[]}`, intPtr(1))

	var existing model.Inbound
	if err := database.GetDB().Where("tag = ?", "n1-in-443-tcp").First(&existing).Error; err != nil {
		t.Fatalf("read seeded row: %v", err)
	}

	svc := &InboundService{}
	update := existing
	update.Port = 8443
	update.Tag = "n1-in-443-tcp"
	update.NodeID = nil
	got, _, _ := svc.UpdateInbound(&update, true)
	if got.Tag != "n1-in-8443-tcp" {
		t.Fatalf("node prefix must survive a port change, got %q", got.Tag)
	}
}

// a tag the user set by hand (doesn't match the canonical shape) survives a
// port change untouched.
func TestUpdateInbound_KeepsCustomTagOnPortChange(t *testing.T) {
	setupConflictDB(t)
	seedInboundConflict(t, "my-custom-tag", "0.0.0.0", 22435, model.VLESS, `{"network":"tcp"}`, `{"clients":[]}`)

	var existing model.Inbound
	if err := database.GetDB().Where("tag = ?", "my-custom-tag").First(&existing).Error; err != nil {
		t.Fatalf("read seeded row: %v", err)
	}

	svc := &InboundService{}
	update := existing
	update.Port = 33000
	update.Tag = "my-custom-tag"
	got, _, err := svc.UpdateInbound(&update, true)
	if err != nil {
		t.Fatalf("UpdateInbound: %v", err)
	}

	var reloaded model.Inbound
	if err := database.GetDB().First(&reloaded, existing.Id).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.Tag != "my-custom-tag" {
		t.Fatalf("persisted tag = %q, want my-custom-tag", reloaded.Tag)
	}
	if got.Tag != "my-custom-tag" {
		t.Fatalf("returned tag = %q, want my-custom-tag", got.Tag)
	}
}

func TestUpdateInbound_PreservesShareAddressFieldsWhenOmitted(t *testing.T) {
	setupConflictDB(t)

	existing := model.Inbound{
		Tag:               "in-443-tcp",
		Enable:            true,
		Listen:            "0.0.0.0",
		Port:              443,
		Protocol:          model.VLESS,
		StreamSettings:    `{"network":"tcp"}`,
		Settings:          `{"clients":[]}`,
		ShareAddrStrategy: "custom",
		ShareAddr:         "  edge.example.com  ",
	}
	if err := database.GetDB().Create(&existing).Error; err != nil {
		t.Fatalf("seed inbound: %v", err)
	}

	update := existing
	update.Remark = "updated"
	update.ShareAddrStrategy = ""
	update.ShareAddr = ""

	svc := &InboundService{}
	got, _, err := svc.UpdateInbound(&update, true)
	if err != nil {
		t.Fatalf("UpdateInbound: %v", err)
	}

	var reloaded model.Inbound
	if err := database.GetDB().First(&reloaded, existing.Id).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.ShareAddrStrategy != "custom" || reloaded.ShareAddr != "edge.example.com" {
		t.Fatalf("persisted share fields = (%q, %q), want (custom, edge.example.com)", reloaded.ShareAddrStrategy, reloaded.ShareAddr)
	}
	if got.ShareAddrStrategy != "custom" || got.ShareAddr != "edge.example.com" {
		t.Fatalf("returned share fields = (%q, %q), want (custom, edge.example.com)", got.ShareAddrStrategy, got.ShareAddr)
	}
}

func TestNormalizeInboundShareAddressStrict_RequiresHostOnly(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		want    string
		wantErr bool
	}{
		{name: "hostname", addr: " edge.example.com ", want: "edge.example.com"},
		{name: "ipv4", addr: "203.0.113.10", want: "203.0.113.10"},
		{name: "bare ipv6", addr: "2001:db8::1", want: "[2001:db8::1]"},
		{name: "bracketed ipv6", addr: "[2001:db8::2]", want: "[2001:db8::2]"},
		{name: "scheme rejected", addr: "https://edge.example.com", wantErr: true},
		{name: "port rejected", addr: "edge.example.com:8443", wantErr: true},
		{name: "bracketed ipv6 port rejected", addr: "[2001:db8::1]:8443", wantErr: true},
		{name: "path rejected", addr: "edge.example.com/path", wantErr: true},
		{name: "space rejected", addr: "bad host", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inbound := &model.Inbound{
				ShareAddrStrategy: "custom",
				ShareAddr:         tt.addr,
			}
			err := normalizeInboundShareAddressStrict(inbound)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("normalizeInboundShareAddressStrict(%q) expected error", tt.addr)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeInboundShareAddressStrict(%q): %v", tt.addr, err)
			}
			if inbound.ShareAddr != tt.want {
				t.Fatalf("ShareAddr = %q, want %q", inbound.ShareAddr, tt.want)
			}
		})
	}
}

// Regression: editing an existing shared-port inbound via a request body that
// omits SharedPort (the normal admin-UI path) must NOT silently downgrade the
// inbound to non-shared.  The DB's SharedPort=true must be preserved so that
// (a) resolveListenPort keeps the previously-allocated internal ListenPort
// instead of resetting it to the public Port, and (b) generateInboundTag
// includes the SNI/Path identifier suffix.
func TestUpdateInbound_PreservesSharedPortWhenOmitted(t *testing.T) {
	setupConflictDB(t)

	// Seed a shared-port inbound with an internal ListenPort and a reality
	// StreamSettings whose SNI is www.nvidia.com.  The Tag is the correct
	// auto-generated form (port-identifier-transport) so that isAutoGeneratedTag
	// recognises it and the reset-then-regenerate path actually fires.
	existing := model.Inbound{
		Tag:            "in-443-www-nvidia-com-tcp",
		Enable:         true,
		Listen:         "0.0.0.0",
		Port:           443,
		ListenPort:     20000,
		SharedPort:     true,
		Protocol:       model.VLESS,
		StreamSettings: `{"security":"reality","realitySettings":{"serverNames":["www.nvidia.com"],"shortIds":["abc"]}}`,
		Settings:       `{"clients":[]}`,
	}
	if err := database.GetDB().Create(&existing).Error; err != nil {
		t.Fatalf("seed shared-port inbound: %v", err)
	}

	// Simulate the admin UI: update the inbound with SharedPort omitted
	// (Go zero value = false) — exactly what happens when the frontend
	// serialises the form without a sharedPort toggle.
	update := existing
	update.SharedPort = false // mimics omission from JSON body
	update.ListenPort = 0     // API doesn't carry this either
	update.Remark = "updated"

	svc := &InboundService{}
	got, _, err := svc.UpdateInbound(&update, false)
	if err != nil {
		t.Fatalf("UpdateInbound: %v", err)
	}

	// (a) ListenPort must still be 20000 — not reset to 443.
	var reloaded model.Inbound
	if err := database.GetDB().First(&reloaded, existing.Id).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.ListenPort != 20000 {
		t.Fatalf("ListenPort = %d, want 20000 (should not be reset to Port=%d)", reloaded.ListenPort, reloaded.Port)
	}
	if got.ListenPort != 20000 {
		t.Fatalf("returned ListenPort = %d, want 20000", got.ListenPort)
	}

	// (b) Tag must carry the SNI identifier suffix, proving
	// generateInboundTag saw SharedPort=true and extracted the SNI.
	// composeInboundTag produces port-identifier-transport: in-443-www-nvidia-com-tcp.
	if reloaded.Tag != "in-443-www-nvidia-com-tcp" {
		t.Fatalf("persisted tag = %q, want in-443-www-nvidia-com-tcp (SNI suffix missing or wrong order)", reloaded.Tag)
	}
	if got.Tag != "in-443-www-nvidia-com-tcp" {
		t.Fatalf("returned tag = %q, want in-443-www-nvidia-com-tcp", got.Tag)
	}
}

// When the client explicitly sends sharedPort=true, the inbound must actually
// transition from non-shared to shared: SharedPort must be true, ListenPort
// must be allocated from the internal range (not left equal to Port), and
// Listen must be forced to 127.0.0.1.
func TestUpdateInbound_ExplicitSharedPortTrueTransition(t *testing.T) {
	setupConflictDB(t)

	// Seed a non-shared inbound.
	existing := model.Inbound{
		Tag:        "in-8080-tcp",
		Enable:     true,
		Listen:     "0.0.0.0",
		Port:       8080,
		ListenPort: 8080, // equals Port — the non-shared default
		Protocol:   model.VLESS,
		Settings:   `{"clients":[]}`,
	}
	if err := database.GetDB().Create(&existing).Error; err != nil {
		t.Fatalf("seed inbound: %v", err)
	}

	svc := &InboundService{}
	update := existing
	update.SharedPort = true  // explicit: client sent "sharedPort": true
	update.ListenPort = 0     // API doesn't carry this
	update.Remark = "toggled"

	got, _, err := svc.UpdateInbound(&update, true)
	if err != nil {
		t.Fatalf("UpdateInbound: %v", err)
	}

	if !got.SharedPort {
		t.Fatalf("SharedPort = false, want true (explicit toggle was ignored)")
	}
	if got.ListenPort < 20000 || got.ListenPort > 39999 {
		t.Fatalf("ListenPort = %d, want 20000-39999 (must not equal public Port 8080)", got.ListenPort)
	}
	if got.Listen != "127.0.0.1" {
		t.Fatalf("Listen = %q, want 127.0.0.1", got.Listen)
	}

	var reloaded model.Inbound
	if err := database.GetDB().First(&reloaded, existing.Id).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !reloaded.SharedPort {
		t.Fatalf("persisted SharedPort = false, want true")
	}
	if reloaded.ListenPort < 20000 || reloaded.ListenPort > 39999 {
		t.Fatalf("persisted ListenPort = %d, want 20000-39999", reloaded.ListenPort)
	}
}

// When the client explicitly sends sharedPort=false on an existing shared-port
// inbound, the inbound must actually transition back to non-shared: SharedPort
// becomes false and ListenPort is reset to equal Port.
func TestUpdateInbound_ExplicitSharedPortFalseTransition(t *testing.T) {
	setupConflictDB(t)

	// Seed a shared-port inbound.
	existing := model.Inbound{
		Tag:        "in-443-tcp",
		Enable:     true,
		Listen:     "127.0.0.1",
		Port:       443,
		ListenPort: 20000,
		SharedPort: true,
		Protocol:   model.VLESS,
		Settings:   `{"clients":[]}`,
	}
	if err := database.GetDB().Create(&existing).Error; err != nil {
		t.Fatalf("seed inbound: %v", err)
	}

	svc := &InboundService{}
	update := existing
	update.SharedPort = false // explicit: client sent "sharedPort": false
	update.ListenPort = 0

	got, _, err := svc.UpdateInbound(&update, true)
	if err != nil {
		t.Fatalf("UpdateInbound: %v", err)
	}

	if got.SharedPort {
		t.Fatalf("SharedPort = true, want false (explicit disable was ignored)")
	}
	if got.ListenPort != 443 {
		t.Fatalf("ListenPort = %d, want 443 (should equal public Port after disabling)", got.ListenPort)
	}

	var reloaded model.Inbound
	if err := database.GetDB().First(&reloaded, existing.Id).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.SharedPort {
		t.Fatalf("persisted SharedPort = true, want false")
	}
	if reloaded.ListenPort != 443 {
		t.Fatalf("persisted ListenPort = %d, want 443", reloaded.ListenPort)
	}
}
