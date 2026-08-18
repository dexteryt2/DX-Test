package job

import (
	"encoding/json"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/mtproto"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/web/websocket"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
)

// staleDeleteThreshold is the number of consecutive ticks a label must be
// absent before it is actually deleted. This prevents a single race or
// parse hiccup from permanently destroying a just-created client's data.
const staleDeleteThreshold = 2

// MtprotoJob reconciles the running mtg sidecar processes against the enabled
// mtproto inbounds in the database, restarts any that crashed, and folds the
// per-inbound traffic scraped from each mtg metrics endpoint into the usual
// inbound traffic accounting.
type MtprotoJob struct {
	inboundService service.InboundService

	// missingSince tracks labels that were present in prevLabels but absent
	// from allLabels on a given tick. The value is the tick number when the
	// label was first observed missing. A label is only deleted once it has
	// been continuously missing for staleDeleteThreshold consecutive ticks.
	missingSince map[string]int
	// tickCounter is incremented on each Run() call.
	tickCounter int
}

// NewMtprotoJob creates a new mtproto reconcile/traffic job instance.
func NewMtprotoJob() *MtprotoJob {
	return &MtprotoJob{
		missingSince: make(map[string]int),
	}
}

// Run reconciles desired mtproto inbounds with running mtg processes,
// synchronises ClientTraffic rows for each secret, and records both
// aggregate and per-client traffic deltas.
func (j *MtprotoJob) Run() {
	j.tickCounter++

	inbounds, err := j.inboundService.GetAllInbounds()
	if err != nil {
		logger.Warning("mtproto job: get inbounds failed:", err)
		return
	}

	// Build the UNFILTERED desired list — every configured secret, regardless
	// of enable/disable state. This is used for ClientTraffic row lifecycle
	// (create/delete) so that disabled secrets keep their rows, Up/Down/Total
	// history, and Enable=false flag intact.
	var allDesired []mtproto.Instance
	routedTags := make(map[string]bool)
	for _, ib := range inbounds {
		if ib.Protocol != model.MTProto || !ib.Enable || ib.NodeID != nil {
			continue
		}
		if inst, ok := mtproto.InstanceFromInbound(ib); ok {
			allDesired = append(allDesired, inst)
			if inst.RouteThroughXray {
				routedTags[inst.Tag] = true
			}
		}
	}

	// Run EnsureMtprotoBackfill on each inbound to persist migrated labels
	// and correct subIds. This is idempotent (no-op when needsBackfill is
	// false) and runs once per inbound per reconcile cycle, ensuring any
	// deployment's old-format data gets migrated on first load.
	for _, ib := range inbounds {
		if ib.Protocol != model.MTProto || !ib.Enable || ib.NodeID != nil {
			continue
		}
		if _, err := j.inboundService.EnsureMtprotoBackfill(ib); err != nil {
			logger.Warningf("mtproto job: backfill inbound %d failed: %v", ib.Id, err)
		}
	}

	// Build a FILTERED copy that excludes disabled secrets. This is used ONLY
	// for Reconcile so the running mtg-multi process drops connections for
	// over-limit/expired users. The filtering must NOT touch the ClientTraffic
	// row lifecycle — see the comment on allDesired above.
	disabledLabels := j.disabledMtprotoLabels(allDesired)
	filteredDesired := make([]mtproto.Instance, len(allDesired))
	for i, inst := range allDesired {
		if len(disabledLabels) > 0 {
			filteredDesired[i] = filterDisabledSecrets(inst, disabledLabels)
		} else {
			filteredDesired[i] = inst
		}
	}

	// Parse per-secret metadata (totalGB, group) from inbound settings so
	// syncMtprotoClientStats can apply volume limits when creating rows.
	secretMeta := j.parseSecretMeta(inbounds)

	mgr := mtproto.GetManager()

	// Capture previous labels BEFORE reconcile so we can detect removals.
	prevLabels := mgr.ActiveLabels()

	// Reconcile uses the FILTERED list so disabled secrets are excluded from
	// the mtg-multi [secrets] TOML.
	mgr.Reconcile(filteredDesired)

	// Sync ClientRecord + ClientInbound + MtprotoClientTraffic rows using the
	// UNFILTERED list so disabled secrets keep their rows.
	j.syncMtprotoClientStats(mgr, allDesired, prevLabels, secretMeta)

	deltas, clientDeltas := mgr.CollectTraffic()
	if len(deltas) == 0 && len(clientDeltas) == 0 {
		return
	}

	// Record aggregate inbound traffic (non-routed) via the standard
	// xray.Traffic path — these are mtg-level byte counts, not per-client.
	traffics := make([]*xray.Traffic, 0, len(deltas))
	for _, d := range deltas {
		if routedTags[d.Tag] {
			continue
		}
		traffics = append(traffics, &xray.Traffic{
			IsInbound: true,
			Tag:       d.Tag,
			Up:        d.Up,
			Down:      d.Down,
		})
	}
	if len(traffics) > 0 {
		if _, _, err := j.inboundService.AddTraffic(traffics, nil); err != nil {
			logger.Warning("mtproto job: add inbound traffic failed:", err)
		}
	}

	// Record per-client deltas into MtprotoClientTraffic (NOT xray.ClientTraffic)
	// so mtg-reported proxy traffic never touches the Xray-only shared-by-email row.
	if len(clientDeltas) > 0 {
		db := database.GetDB()
		for _, cd := range clientDeltas {
			if cd.InboundId == 0 || cd.Email == "" {
				continue
			}
			result := db.Where("inbound_id = ? AND email = ?", cd.InboundId, cd.Email).
				FirstOrCreate(&model.MtprotoClientTraffic{
					InboundId: cd.InboundId,
					Email:     cd.Email,
				})
			if result.Error != nil {
				logger.Warning("mtproto job: create MtprotoClientTraffic row failed:", result.Error)
				continue
			}
			if err := db.Model(&model.MtprotoClientTraffic{}).
				Where("inbound_id = ? AND email = ?", cd.InboundId, cd.Email).
				Updates(map[string]any{
					"up":   gorm.Expr("up + ?", cd.Up),
					"down": gorm.Expr("down + ?", cd.Down),
				}).Error; err != nil {
				logger.Warning("mtproto job: update MtprotoClientTraffic failed:", err)
			}
		}

		// Push the fresh proxy-traffic numbers over websocket right away —
		// otherwise the clients table only reflects the new usage after a
		// manual refresh/refetch, unlike the config (xray) traffic which is
		// broadcast live by xray_traffic_job.go on every collection tick.
		j.broadcastProxyClientStats()
	}
}

// broadcastProxyClientStats pushes a full snapshot of MtprotoClientTraffic
// rows over the existing client_stats websocket channel, under the
// "proxyClients" key. The frontend (useClients.ts) merges "clients" into
// each row's `traffic` field and "proxyClients" into each row's
// `proxyTraffic` field, so Telegram-proxy usage updates live in the table
// exactly like config traffic does, with no page refresh required.
//
// A full snapshot (not just this tick's deltas) is broadcast, matching the
// approach GetAllClientTraffics uses for config traffic, so a client whose
// proxy didn't move bytes this tick doesn't appear to freeze or reset.
func (j *MtprotoJob) broadcastProxyClientStats() {
	if !websocket.HasClients() {
		return
	}
	db := database.GetDB()
	var rows []model.MtprotoClientTraffic
	if err := db.Find(&rows).Error; err != nil {
		logger.Warning("mtproto job: get all MtprotoClientTraffic rows for websocket failed:", err)
		return
	}
	if len(rows) == 0 {
		return
	}
	websocket.BroadcastClientStats(map[string]any{
		"proxyClients": rows,
	})
}

// syncMtprotoClientStats ensures a full client representation exists for every
// active secret label and removes rows for labels that were deleted.
// For each label, it creates/maintains:
//   - clients (ClientRecord): the canonical client identity row
//   - client_inbounds (ClientInbound): the join table linking client -> inbound
//   - mtproto_client_traffics (MtprotoClientTraffic): the MTProto-only traffic row
//
// This replaces the old approach of writing into the shared xray.ClientTraffic
// table, which caused config traffic and proxy traffic to collide.
func (j *MtprotoJob) syncMtprotoClientStats(mgr *mtproto.Manager, desired []mtproto.Instance, prevLabels map[int][]string, secretMeta map[string]secretMeta) {
	// Collect all labels across all inbounds. A single email may appear in
	// multiple MTProto inbounds — this is the normal, expected case, identical
	// to a VLESS client attached to multiple inbounds.
	allLabels := make(map[string]struct{}, len(desired)*2)
	for _, inst := range desired {
		for i := range inst.Secrets {
			allLabels[mtproto.LabelForSecret(inst, i)] = struct{}{}
		}
	}

	// Sync ClientRecord + ClientInbound links via SyncInbound for each
	// inbound, passing the appropriate clients list for that inbound.
	for _, inst := range desired {
		clients := make([]model.Client, 0, len(inst.Secrets))
		for i := range inst.Secrets {
			label := mtproto.LabelForSecret(inst, i)
			c := model.Client{
				Email:  label,
				Enable: true,
				SubID:  inst.Secrets[i].SubID,
			}
			if meta, ok := secretMeta[label]; ok {
				c.Group = meta.Group
			}
			clients = append(clients, c)
		}
		if err := (&service.ClientService{}).SyncInbound(nil, inst.Id, clients); err != nil {
			logger.Warningf("mtproto job: sync inbound %d client records failed: %v", inst.Id, err)
		}
	}

	// Ensure a MtprotoClientTraffic row exists for every (inboundId, label)
	// pair and set the volume limit from secretMeta.
	db := database.GetDB()
	for _, inst := range desired {
		for i := range inst.Secrets {
			label := mtproto.LabelForSecret(inst, i)
			meta, _ := secretMeta[label]
			// meta.TotalGB is already in raw bytes — the frontend's
			// gbToBytes() converts the user's GB input before sending
			// it to the backend, where it is stored as-is in
			// secretMeta[label].totalGB.  Do NOT multiply by 1024^3
			// here; that would double-convert and inflate e.g. 0.01 GB
			// (≈10 MB) into ~10 PB, making the limit unenforceable.

			// Upsert: create if missing, update Total if present.
			result := db.Where("inbound_id = ? AND email = ?", inst.Id, label).
				FirstOrCreate(&model.MtprotoClientTraffic{
					InboundId: inst.Id,
					Email:     label,
					Total:     meta.TotalGB,
				})
			if result.Error != nil {
				logger.Warning("mtproto job: create MtprotoClientTraffic failed:", result.Error)
				continue
			}
			// Always refresh Total in case secretMeta was updated.
			if err := db.Model(&model.MtprotoClientTraffic{}).
				Where("inbound_id = ? AND email = ?", inst.Id, label).
				Update("total", meta.TotalGB).Error; err != nil {
				logger.Warning("mtproto job: update MtprotoClientTraffic total failed:", err)
			}
		}
	}

	// Remove rows for labels that no longer exist in ANY inbound.
	// To avoid a single race or parse hiccup destroying a just-created
	// client's data, a label must be continuously absent for
	// staleDeleteThreshold consecutive ticks before deletion.
	for id, labels := range prevLabels {
		for _, label := range labels {
			if _, exists := allLabels[label]; !exists {
				if firstSeen, ok := j.missingSince[label]; !ok {
					// First tick where this label is missing — record it.
					j.missingSince[label] = j.tickCounter
				} else if j.tickCounter-firstSeen >= staleDeleteThreshold {
					// Label has been missing for enough ticks — delete it.
					logger.Infof("mtproto job: removing stale client stat %q for inbound %d (absent for %d ticks)", label, id, j.tickCounter-firstSeen)
					if err := j.inboundService.DelClientStat(db, label); err != nil {
						logger.Warning("mtproto job: del client stat failed:", err)
					}
					// Also remove the dedicated MTProto traffic row.
					db.Where("inbound_id = ? AND email = ?", id, label).Delete(&model.MtprotoClientTraffic{})
					// Also remove the ClientRecord so the client list doesn't
					// show an orphaned ghost row for a removed secret.
					if err := db.Where("email = ?", label).Delete(&model.ClientRecord{}).Error; err != nil {
						logger.Warning("mtproto job: del client record failed:", err)
					}
					delete(j.missingSince, label)
				}
				// else: label is still within the grace period — do nothing.
			} else {
				// Label reappeared — clear any pending deletion.
				delete(j.missingSince, label)
			}
		}
	}
}

// secretMeta holds per-secret metadata stored in the inbound's settings JSON
// by the TelegramProxyFormModal frontend. The map in settings is keyed by
// label (ClientTraffic.Email), not by raw secret value.
type secretMeta struct {
	TotalGB int64  `json:"totalGB"`
	Group   string `json:"group"`
}

// parseSecretMeta extracts per-secret metadata (totalGB, group) from each
// MTProto inbound's settings JSON. Returns a map keyed by label (the value
// returned by LabelForSecret, which is also ClientTraffic.Email).
// Keying by label — not by secret — ensures that regenerating a secret while
// keeping the same label preserves the client's volume limit and group.
func (j *MtprotoJob) parseSecretMeta(inbounds []*model.Inbound) map[string]secretMeta {
	result := make(map[string]secretMeta)
	for _, ib := range inbounds {
		if ib.Protocol != model.MTProto || ib.Settings == "" {
			continue
		}
		var parsed struct {
			SecretMeta map[string]secretMeta `json:"secretMeta"`
		}
		if err := json.Unmarshal([]byte(ib.Settings), &parsed); err != nil {
			continue
		}
		for k, v := range parsed.SecretMeta {
			result[k] = v
		}
	}
	return result
}

// disabledMtprotoLabels returns the set of labels (emails) for which the
// MtprotoClientTraffic row shows Up+Down >= Total (depleted) or the
// corresponding xray.ClientTraffic row is disabled. This is how the panel
// enforces per-secret volume limits: here we prevent those secrets from
// being emitted in the mtg TOML so the user's connection is actually dropped.
func (j *MtprotoJob) disabledMtprotoLabels(desired []mtproto.Instance) map[string]bool {
	// Collect all labels across desired instances.
	type labelInfo struct {
		inboundID int
		label     string
	}
	var allInfos []labelInfo
	for _, inst := range desired {
		for i := range inst.Secrets {
			allInfos = append(allInfos, labelInfo{
				inboundID: inst.Id,
				label:     mtproto.LabelForSecret(inst, i),
			})
		}
	}
	if len(allInfos) == 0 {
		return nil
	}

	disabled := make(map[string]bool, len(allInfos))
	db := database.GetDB()

	// Check MtprotoClientTraffic for depletion (Up+Down >= Total).
	for _, info := range allInfos {
		var row model.MtprotoClientTraffic
		if err := db.Where("inbound_id = ? AND email = ?", info.inboundID, info.label).First(&row).Error; err != nil {
			continue
		}
		if row.Total > 0 && row.Up+row.Down >= row.Total {
			disabled[info.label] = true
		}
	}

	// Also check xray.ClientTraffic for the Enable=false flag (set by
	// disableInvalidClients for clients that were depleted via the
	// shared xray traffic path before the migration).
	var labels []string
	for _, info := range allInfos {
		if !disabled[info.label] {
			labels = append(labels, info.label)
		}
	}
	if len(labels) > 0 {
		type result struct {
			Email string
		}
		var rows []result
		if err := db.Model(xray.ClientTraffic{}).
			Select("email").
			Where("email IN ? AND enable = ?", labels, false).
			Find(&rows).Error; err != nil {
			if err != gorm.ErrRecordNotFound {
				logger.Warning("mtproto job: query disabled labels failed:", err)
			}
		}
		for _, r := range rows {
			disabled[r.Email] = true
		}
	}

	if len(disabled) == 0 {
		return nil
	}
	return disabled
}

// filterDisabledSecrets returns a copy of inst with secrets whose labels
// appear in disabled removed. When all secrets are disabled, returns an
// instance with an empty Secrets slice (the inbound effectively becomes a
// no-op).
func filterDisabledSecrets(inst mtproto.Instance, disabled map[string]bool) mtproto.Instance {
	if len(disabled) == 0 {
		return inst
	}
	var filtered []mtproto.SecretEntry
	for i, s := range inst.Secrets {
		label := mtproto.LabelForSecret(inst, i)
		if !disabled[label] {
			filtered = append(filtered, s)
		} else {
			logger.Infof("mtproto job: secret %q (inbound %d) is over-limit/expired, excluded from config", label, inst.Id)
		}
	}
	inst.Secrets = filtered
	return inst
}
