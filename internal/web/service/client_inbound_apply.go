package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
	"github.com/mhsanaei/3x-ui/v3/internal/util/random"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
)

// --- MTProto-specific settings helpers ---
// MTProto inbound settings store secrets as a "secrets" array (of objects with
// "secret" and "label" keys) plus a "secretMeta" map keyed by label.  These
// helpers manipulate that format.  They preserve all other top-level settings
// keys (fakeTlsDomain, debug, preferIp, ...) untouched.

// mtprotoAddSecretToSettings appends a secret entry (label → secret) and its
// metadata (TotalGB, Group) to the inbound's settings JSON.
// mtprotoProxyLabel returns the label for a client's MTProto secret.
// The label IS the plain client email — identical to how every other
// protocol uses email as the stable client identity.  One ClientRecord +
// one ClientTraffic row per email, with multiple ClientInbound join rows
// for multi-inbound attachments.  The inboundId parameter is unused but
// kept in the signature for call-site compatibility.
func mtprotoProxyLabel(email string, _ int) string {
	return email
}

func mtprotoAddSecretToSettings(settings map[string]any, label, secret string, totalGB int64, group string, subId string) {
	// Ensure secrets array exists.
	secretsRaw, _ := settings["secrets"].([]any)
	if secretsRaw == nil {
		secretsRaw = []any{}
	}
	// Append the new entry as an object {secret, label, subId}.
	entry := map[string]any{"secret": secret, "label": label}
	if subId != "" {
		entry["subId"] = subId
	}
	secretsRaw = append(secretsRaw, entry)
	settings["secrets"] = secretsRaw

	// Ensure secretMeta map exists.
	secretMeta, _ := settings["secretMeta"].(map[string]any)
	if secretMeta == nil {
		secretMeta = make(map[string]any)
	}
	secretMeta[label] = map[string]any{"totalGB": totalGB, "group": group}
	settings["secretMeta"] = secretMeta
}

// mtprotoUpdateSecretInSettings updates an existing secret entry matched by
// label.  Returns true if found and updated.
func mtprotoUpdateSecretInSettings(settings map[string]any, oldEmail, newLabel, newSecret string, totalGB int64, group string, subId string) bool {
	secretsRaw, _ := settings["secrets"].([]any)
	found := false
	for i, raw := range secretsRaw {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if lbl, _ := entry["label"].(string); lbl == oldEmail {
			entry["secret"] = newSecret
			entry["label"] = newLabel
			if subId != "" {
				entry["subId"] = subId
			}
			secretsRaw[i] = entry
			found = true
			break
		}
	}
	if !found {
		return false
	}
	settings["secrets"] = secretsRaw

	// Update secretMeta: remove old key, add new key.
	secretMeta, _ := settings["secretMeta"].(map[string]any)
	if secretMeta == nil {
		secretMeta = make(map[string]any)
	}
	delete(secretMeta, oldEmail)
	secretMeta[newLabel] = map[string]any{"totalGB": totalGB, "group": group}
	settings["secretMeta"] = secretMeta
	return true
}

// mtprotoRemoveSecretFromSettings removes a secret entry matched by label.
// Returns true if found and removed.
func mtprotoRemoveSecretFromSettings(settings map[string]any, email string) bool {
	secretsRaw, _ := settings["secrets"].([]any)
	found := false
	newSecrets := make([]any, 0, len(secretsRaw))
	for _, raw := range secretsRaw {
		entry, ok := raw.(map[string]any)
		if !ok {
			newSecrets = append(newSecrets, raw)
			continue
		}
		if lbl, _ := entry["label"].(string); lbl == email {
			found = true
			continue // skip — remove
		}
		newSecrets = append(newSecrets, entry)
	}
	if !found {
		return false
	}
	settings["secrets"] = newSecrets

	// Remove from secretMeta too.
	secretMeta, _ := settings["secretMeta"].(map[string]any)
	if secretMeta != nil {
		delete(secretMeta, email)
		settings["secretMeta"] = secretMeta
	}
	return true
}

// mtprotoCheckLabelUniqueness scans the "secrets" array inside a settings map
// and returns an error if any two entries share the same label.  This mirrors
// mtproto.ValidateMtprotoLabelUniqueness but works directly on the JSON
// map[string]any representation used in the client CRUD paths, without
// requiring a round-trip through InstanceFromInbound.
func mtprotoCheckLabelUniqueness(settings map[string]any) error {
	secretsRaw, _ := settings["secrets"].([]any)
	if len(secretsRaw) < 2 {
		return nil
	}
	seen := make(map[string]struct{}, len(secretsRaw))
	for _, raw := range secretsRaw {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		label, _ := entry["label"].(string)
		if label == "" {
			continue
		}
		if _, dup := seen[label]; dup {
			return common.NewError("duplicate MTProto label %q within this inbound — each client attached to an MTProto inbound must have a unique email", label)
		}
		seen[label] = struct{}{}
	}
	return nil
}

// delInboundClients removes several clients from a single inbound in one pass:
// one settings rewrite, one runtime sweep, one Save and one SyncInbound for the
// whole batch, instead of repeating the full per-client cycle. It mirrors the
// semantics of DelInboundClientByEmail for each removed client. needRestart is
// the OR across all removals.
func (s *ClientService) delInboundClients(inboundSvc *InboundService, inboundId int, recs []*model.ClientRecord, keepTraffic bool) (bool, error) {
	if len(recs) == 0 {
		return false, nil
	}
	defer lockInbound(inboundId).Unlock()

	oldInbound, err := inboundSvc.GetInbound(inboundId)
	if err != nil {
		logger.Error("Load Old Data Error")
		return false, err
	}

	var settings map[string]any
	if err := json.Unmarshal([]byte(oldInbound.Settings), &settings); err != nil {
		return false, err
	}

	// Match by email — the client's stable identity (see Delete). Removes every
	// entry carrying a wanted email, independent of credential drift.
	wanted := make(map[string]struct{}, len(recs))
	for _, rec := range recs {
		if rec.Email != "" {
			wanted[rec.Email] = struct{}{}
		}
	}

	interfaceClients, ok := settings["clients"].([]any)
	if !ok {
		return false, common.NewError("invalid clients format in inbound settings")
	}

	type removedClient struct {
		email      string
		needApiDel bool
	}
	removed := make([]removedClient, 0, len(wanted))
	newClients := make([]any, 0, len(interfaceClients))
	for _, client := range interfaceClients {
		c, ok := client.(map[string]any)
		if !ok {
			newClients = append(newClients, client)
			continue
		}
		email, _ := c["email"].(string)
		if _, hit := wanted[email]; hit && email != "" {
			enable, _ := c["enable"].(bool)
			removed = append(removed, removedClient{email: email, needApiDel: enable})
			continue
		}
		newClients = append(newClients, client)
	}

	if len(removed) == 0 {
		return false, nil
	}

	db := database.GetDB()
	newClients = compactOrphans(db, newClients)
	if newClients == nil {
		newClients = []any{}
	}
	settings["clients"] = newClients
	newSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return false, err
	}
	oldInbound.Settings = string(newSettings)

	var sharedSet map[string]bool
	if !keepTraffic {
		removedEmails := make([]string, 0, len(removed))
		for _, r := range removed {
			if r.email != "" {
				removedEmails = append(removedEmails, r.email)
			}
		}
		var sharedErr error
		sharedSet, sharedErr = inboundSvc.emailsUsedByOtherInbounds(removedEmails, inboundId)
		if sharedErr != nil {
			return false, sharedErr
		}
	}

	needRestart := false
	markDirty := false
	for _, r := range removed {
		email := r.email
		emailShared := sharedSet[strings.ToLower(strings.TrimSpace(email))]
		if !emailShared && !keepTraffic {
			if err := inboundSvc.DelClientIPs(db, email); err != nil {
				logger.Error("Error in delete client IPs")
				return needRestart, err
			}
		}
		if len(email) > 0 {
			var enables []bool
			if err := db.Model(xray.ClientTraffic{}).Where("email = ?", email).Limit(1).Pluck("enable", &enables).Error; err != nil {
				logger.Error("Get stats error")
				return needRestart, err
			}
			notDepleted := len(enables) > 0 && enables[0]
			if !emailShared && !keepTraffic {
				if err := inboundSvc.DelClientStat(db, email); err != nil {
					logger.Error("Delete stats Data Error")
					return needRestart, err
				}
			}
			if r.needApiDel && notDepleted && oldInbound.NodeID == nil {
				rt, rterr := inboundSvc.runtimeFor(oldInbound)
				if rterr != nil {
					needRestart = true
				} else if err1 := rt.RemoveUser(context.Background(), oldInbound, email); err1 != nil {
					if !strings.Contains(err1.Error(), fmt.Sprintf("User %s not found.", email)) {
						needRestart = true
					}
				}
			}
		}
		if oldInbound.NodeID != nil && len(email) > 0 {
			rt, push, dirty, perr := inboundSvc.nodePushPlan(oldInbound)
			if perr != nil {
				return needRestart, perr
			}
			if dirty {
				markDirty = true
			}
			if push {
				if err1 := rt.DeleteUser(context.Background(), oldInbound, email); err1 != nil {
					logger.Warning("Error in deleting client on", rt.Name(), ":", err1)
					markDirty = true
				}
			}
		}
	}

	if err := db.Save(oldInbound).Error; err != nil {
		return needRestart, err
	}
	finalClients, gcErr := inboundSvc.GetClients(oldInbound)
	if gcErr != nil {
		return needRestart, gcErr
	}
	if err := s.SyncInbound(db, inboundId, finalClients); err != nil {
		return needRestart, err
	}
	if markDirty && oldInbound.NodeID != nil {
		if dErr := (&NodeService{}).MarkNodeDirty(*oldInbound.NodeID); dErr != nil {
			logger.Warning("mark node dirty failed:", dErr)
		}
	}
	return needRestart, nil
}

func (s *ClientService) checkEmailsExistForClients(inboundSvc *InboundService, clients []model.Client, emailSubIDs map[string]string) (string, error) {
	if emailSubIDs == nil {
		var err error
		emailSubIDs, err = inboundSvc.getAllEmailSubIDs()
		if err != nil {
			return "", err
		}
	}
	seen := make(map[string]string, len(clients))
	for _, client := range clients {
		if client.Email == "" {
			continue
		}
		key := strings.ToLower(client.Email)
		if prev, ok := seen[key]; ok {
			if prev != client.SubID || client.SubID == "" {
				return client.Email, nil
			}
			continue
		}
		seen[key] = client.SubID
		if existingSub, ok := emailSubIDs[key]; ok {
			if client.SubID == "" || existingSub == "" || existingSub != client.SubID {
				return client.Email, nil
			}
		}
	}
	return "", nil
}

func (s *ClientService) AddInboundClient(inboundSvc *InboundService, data *model.Inbound) (bool, error) {
	return s.addInboundClient(inboundSvc, data, nil, nil)
}

// addInboundClient is AddInboundClient with an optional precomputed email→subId
// map and an optional caller-supplied outer transaction.  Bulk callers pass a
// single snapshot so the global getAllEmailSubIDs scan runs once for the whole
// batch instead of once per target inbound; a nil map makes it compute its own
// (the single-add path).  When outerTx is non-nil the function participates in
// the caller's transaction via savepoints instead of managing its own; when nil
// it opens and commits/rolls back its own transaction (standalone behavior).
func (s *ClientService) addInboundClient(inboundSvc *InboundService, data *model.Inbound, emailSubIDs map[string]string, outerTx *gorm.DB) (bool, error) {
	defer lockInbound(data.Id).Unlock()

	clients, err := inboundSvc.GetClients(data)
	if err != nil {
		return false, err
	}

	var oldInbound *model.Inbound
	var oldSettings map[string]any
	var interfaceClients []any

	oldInbound, err = inboundSvc.GetInbound(data.Id)
	if err != nil {
		return false, err
	}

	if oldInbound.Protocol == model.MTProto {
		// MTProto: secrets/secretMeta format — no "clients" array.
		_ = json.Unmarshal([]byte(oldInbound.Settings), &oldSettings)
		if oldSettings == nil {
			oldSettings = make(map[string]any)
		}
		var incoming map[string]any
		_ = json.Unmarshal([]byte(data.Settings), &incoming)
		if secretsArr, ok := incoming["secrets"].([]any); ok {
			for _, raw := range secretsArr {
				entry, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				label, _ := entry["label"].(string)
				secret, _ := entry["secret"].(string)
				subId, _ := entry["subId"].(string)
				var totalGB int64
				if meta, ok2 := incoming["secretMeta"].(map[string]any); ok2 {
					if m, ok3 := meta[label].(map[string]any); ok3 {
						totalGB = int64(m["totalGB"].(float64))
					}
				}
				mtprotoAddSecretToSettings(oldSettings, label, secret, int64(totalGB), "", subId)
			}
		}
		// Validate that the merged settings don't produce duplicate TOML keys.
		if dupErr := mtprotoCheckLabelUniqueness(oldSettings); dupErr != nil {
			return false, dupErr
		}
		newSettings, mErr := json.MarshalIndent(oldSettings, "", "  ")
		if mErr != nil {
			return false, mErr
		}
		oldInbound.Settings = string(newSettings)
	} else {
		// Non-MTProto: standard clients array format.
		var settings map[string]any
		err = json.Unmarshal([]byte(data.Settings), &settings)
		if err != nil {
			return false, err
		}

		interfaceClients = settings["clients"].([]any)
		nowTs := time.Now().Unix() * 1000
		for i := range interfaceClients {
			if cm, ok := interfaceClients[i].(map[string]any); ok {
				if _, ok2 := cm["created_at"]; !ok2 {
					cm["created_at"] = nowTs
				}
				cm["updated_at"] = nowTs
				existingSub, _ := cm["subId"].(string)
				if strings.TrimSpace(existingSub) == "" {
					cm["subId"] = random.NumLower(16)
				}
				interfaceClients[i] = cm
			}
		}
		existEmail, err := s.checkEmailsExistForClients(inboundSvc, clients, emailSubIDs)
		if err != nil {
			return false, err
		}
		if existEmail != "" {
			return false, common.NewError("Duplicate email:", existEmail)
		}

		for _, client := range clients {
			if strings.TrimSpace(client.Email) == "" {
				return false, common.NewError("client email is required")
			}
			switch oldInbound.Protocol {
			case "trojan":
				if client.Password == "" {
					return false, common.NewError("empty client ID")
				}
			case "shadowsocks":
				if client.Email == "" {
					return false, common.NewError("empty client ID")
				}
			case "hysteria":
				if client.Auth == "" {
					return false, common.NewError("empty client ID")
				}
			default:
				if client.ID == "" {
					return false, common.NewError("empty client ID")
				}
			}
		}

		_ = json.Unmarshal([]byte(oldInbound.Settings), &oldSettings)

		if oldInbound.Protocol == model.Shadowsocks {
			applyShadowsocksClientMethod(interfaceClients, oldSettings)
		}

		oldClients := oldSettings["clients"].([]any)
		oldClients = compactOrphans(database.GetDB(), oldClients)
		oldClients = append(oldClients, interfaceClients...)

		oldSettings["clients"] = oldClients

		newSettings, err := json.MarshalIndent(oldSettings, "", "  ")
		if err != nil {
			return false, err
		}
		oldInbound.Settings = string(newSettings)
	}

	db := database.GetDB()
	var tx *gorm.DB
	usesOuterTx := outerTx != nil
	if usesOuterTx {
		tx = outerTx
	} else {
		tx = db.Begin()
	}

	markDirty := false
	defer func() {
		if err != nil {
			if !usesOuterTx {
				tx.Rollback()
			}
			return
		}
		if !usesOuterTx {
			tx.Commit()
		}
		if markDirty && oldInbound.NodeID != nil {
			if dErr := (&NodeService{}).MarkNodeDirty(*oldInbound.NodeID); dErr != nil {
				logger.Warning("mark node dirty failed:", dErr)
			}
		}
	}()

	needRestart := false
	rt, push, dirty, perr := inboundSvc.nodePushPlan(oldInbound)
	if perr != nil {
		err = perr
		return false, err
	}
	if dirty {
		markDirty = true
	}
	if oldInbound.NodeID == nil {
		if !push {
			needRestart = true
		} else {
			for _, client := range clients {
				if len(client.Email) == 0 {
					needRestart = true
					continue
				}
				// MTProto traffic rows are owned exclusively by mtproto_job's
				// syncMtprotoClientStats (MtprotoClientTraffic table), so skip
				// creating an xray.ClientTraffic row here — client.TotalGB is
				// always 0 for MTProto secrets (hardcoded by getMtprotoClients),
				// and Total=0 means "unlimited", which would clobber the real
				// limit until the next reconcile tick corrects it.
				if oldInbound.Protocol != model.MTProto {
					inboundSvc.AddClientStat(tx, data.Id, &client)
				}
				if !client.Enable {
					continue
				}
				// MTProto secrets are managed exclusively by the mtg
				// reconcile job (mtproto_job.go), not through Xray's
				// live API.  Local.AddUser is a no-op for MTProto, but
				// skip it explicitly to avoid a misleading "error" log
				// and to make clear that MTProto does not participate in
				// the Xray hot-reload path.
				if oldInbound.Protocol == model.MTProto {
					continue
				}
				cipher := ""
				if oldInbound.Protocol == "shadowsocks" {
					cipher = oldSettings["method"].(string)
				}
				err1 := rt.AddUser(context.Background(), oldInbound, map[string]any{
					"email":    client.Email,
					"id":       client.ID,
					"auth":     client.Auth,
					"security": client.Security,
					"flow":     client.Flow,
					"password": client.Password,
					"cipher":   cipher,
				})
				if err1 == nil {
					logger.Debug("Client added on", rt.Name(), ":", client.Email)
				} else {
					logger.Debug("Error in adding client on", rt.Name(), ":", err1)
					needRestart = true
				}
			}
		}
	} else {
		for _, client := range clients {
			if len(client.Email) > 0 && oldInbound.Protocol != model.MTProto {
				inboundSvc.AddClientStat(tx, data.Id, &client)
			}
			if push {
				if err1 := rt.AddClient(context.Background(), oldInbound, client); err1 != nil {
					logger.Warning("Error in adding client on", rt.Name(), ":", err1)
					markDirty = true
					push = false
				}
			}
		}
	}

	if err = tx.Save(oldInbound).Error; err != nil {
		return false, err
	}
	finalClients, gcErr := inboundSvc.GetClients(oldInbound)
	if gcErr != nil {
		err = gcErr
		return false, err
	}
	if err = s.SyncInbound(tx, oldInbound.Id, finalClients); err != nil {
		return false, err
	}
	return needRestart, nil
}

func (s *ClientService) UpdateInboundClient(inboundSvc *InboundService, data *model.Inbound, oldEmail string) (bool, error) {
	return s.updateInboundClient(inboundSvc, data, oldEmail, nil)
}

// updateInboundClient is UpdateInboundClient with an optional caller-supplied
// outer transaction.  When outerTx is non-nil the function participates in the
// caller's transaction via savepoints instead of managing its own.
func (s *ClientService) updateInboundClient(inboundSvc *InboundService, data *model.Inbound, oldEmail string, outerTx *gorm.DB) (bool, error) {
	defer lockInbound(data.Id).Unlock()

	clients, err := inboundSvc.GetClients(data)
	if err != nil {
		return false, err
	}

	var settings map[string]any
	err = json.Unmarshal([]byte(data.Settings), &settings)
	if err != nil {
		return false, err
	}

	oldInbound, err := inboundSvc.GetInbound(data.Id)
	if err != nil {
		return false, err
	}

	// MTProto inbound: update the labeled secret in secrets/secretMeta.
	if oldInbound.Protocol == model.MTProto {
		var oldSettings map[string]any
		_ = json.Unmarshal([]byte(oldInbound.Settings), &oldSettings)
		if oldSettings == nil {
			oldSettings = make(map[string]any)
		}
		// Extract new values from the incoming settings stub.
		var incoming map[string]any
		_ = json.Unmarshal([]byte(data.Settings), &incoming)
		newLabel := mtprotoProxyLabel(oldEmail, data.Id)
		newSecret := ""
		var totalGB int64
		if secretsArr, ok := incoming["secrets"].([]any); ok && len(secretsArr) > 0 {
			if entry, ok2 := secretsArr[0].(map[string]any); ok2 {
				if l, _ := entry["label"].(string); l != "" {
					newLabel = l
				}
				newSecret, _ = entry["secret"].(string)
			}
		}
		if meta, ok := incoming["secretMeta"].(map[string]any); ok {
			if m, ok2 := meta[mtprotoProxyLabel(oldEmail, data.Id)].(map[string]any); ok2 {
				totalGB = int64(m["totalGB"].(float64))
			}
		}
		// Prefer the explicit MTProtoTotalGB from the Client struct.
		if len(clients) > 0 && clients[0].MTProtoTotalGB != nil && *clients[0].MTProtoTotalGB > 0 {
			totalGB = *clients[0].MTProtoTotalGB
		}
		if newSecret == "" {
			// Password was already preserved/rotated by the caller; use it.
			if len(clients) > 0 {
				newSecret = clients[0].Password
			}
		}
		subId := ""
		if len(clients) > 0 {
			subId = clients[0].SubID
		}
		mtprotoUpdateSecretInSettings(oldSettings, mtprotoProxyLabel(oldEmail, data.Id), newLabel, newSecret, totalGB, "", subId)
		// Validate that the updated settings don't produce duplicate TOML keys.
		// Without this, renaming a client's email to match another client already
		// on the same inbound silently corrupts the [secrets] table and makes
		// mtg-multi crash-loop with "toml: key X is already defined".
		if dupErr := mtprotoCheckLabelUniqueness(oldSettings); dupErr != nil {
			return false, dupErr
		}
		newSettings, mErr := json.MarshalIndent(oldSettings, "", "  ")
		if mErr != nil {
			return false, mErr
		}
		oldInbound.Settings = string(newSettings)

		db := database.GetDB()
		var tx *gorm.DB
		usesOuterTx := outerTx != nil
		if usesOuterTx {
			tx = outerTx
		} else {
			tx = db.Begin()
		}
		defer func() {
			if err != nil {
				if !usesOuterTx {
					tx.Rollback()
				}
				return
			}
			if !usesOuterTx {
				tx.Commit()
			}
		}()

		if len(oldEmail) > 0 && oldEmail != newLabel {
			// Email changed — update ClientTraffic and ClientRecord.
			if stillUsed, sErr := inboundSvc.emailUsedByOtherInbounds(oldEmail, data.Id); sErr == nil && !stillUsed {
				_ = inboundSvc.DelClientStat(tx, oldEmail)
				// Also remove the dedicated MTProto traffic row for the old label.
				tx.Where("inbound_id = ? AND email = ?", data.Id, oldEmail).Delete(&model.MtprotoClientTraffic{})
			}
			if len(clients) > 0 {
				_ = inboundSvc.UpdateClientStat(tx, newLabel, &clients[0])
			}
		} else if len(clients) > 0 {
			_ = inboundSvc.UpdateClientStat(tx, oldEmail, &clients[0])
		}

		if err = tx.Save(oldInbound).Error; err != nil {
			return false, err
		}
		// MTProto doesn't use the Xray API, so no needRestart from runtime.
		return false, nil
	}

	// --- Non-MTProto path continues below ---
	interfaceClients := settings["clients"].([]any)

	oldClients, err := inboundSvc.GetClients(oldInbound)
	if err != nil {
		return false, err
	}

	newClientId := ""
	switch oldInbound.Protocol {
	case "trojan":
		newClientId = clients[0].Password
	case "shadowsocks":
		newClientId = clients[0].Email
	case "hysteria":
		newClientId = clients[0].Auth
	default:
		newClientId = clients[0].ID
	}

	// Locate the client to replace by email — the client's stable identity.
	// Credentials (uuid/password/auth) can drift from the inbound JSON, so they
	// are never used for matching.
	clientIndex := -1
	for index, oldClient := range oldClients {
		if strings.EqualFold(oldClient.Email, oldEmail) {
			oldEmail = oldClient.Email
			clientIndex = index
			break
		}
	}

	if newClientId == "" || clientIndex == -1 {
		return false, common.NewError("empty client ID")
	}
	if strings.TrimSpace(clients[0].Email) == "" {
		return false, common.NewError("client email is required")
	}

	if clients[0].Email != oldEmail {
		existEmail, err := s.checkEmailsExistForClients(inboundSvc, clients, nil)
		if err != nil {
			return false, err
		}
		if existEmail != "" {
			return false, common.NewError("Duplicate email:", existEmail)
		}
	}

	var oldSettings map[string]any
	err = json.Unmarshal([]byte(oldInbound.Settings), &oldSettings)
	if err != nil {
		return false, err
	}
	settingsClients := oldSettings["clients"].([]any)
	var preservedCreated any
	var preservedSubID string
	if clientIndex >= 0 && clientIndex < len(settingsClients) {
		if oldMap, ok := settingsClients[clientIndex].(map[string]any); ok {
			if v, ok2 := oldMap["created_at"]; ok2 {
				preservedCreated = v
			}
			preservedSubID, _ = oldMap["subId"].(string)
		}
	}
	if len(interfaceClients) > 0 {
		if newMap, ok := interfaceClients[0].(map[string]any); ok {
			if preservedCreated == nil {
				preservedCreated = time.Now().Unix() * 1000
			}
			newMap["created_at"] = preservedCreated
			newMap["updated_at"] = time.Now().Unix() * 1000
			newSub, _ := newMap["subId"].(string)
			if strings.TrimSpace(newSub) == "" {
				if strings.TrimSpace(preservedSubID) != "" {
					newMap["subId"] = preservedSubID
				} else {
					newMap["subId"] = random.NumLower(16)
				}
			}
			interfaceClients[0] = newMap
		}
	}
	if oldInbound.Protocol == model.Shadowsocks {
		applyShadowsocksClientMethod(interfaceClients, oldSettings)
	}
	settingsClients[clientIndex] = interfaceClients[0]
	oldSettings["clients"] = settingsClients

	if oldInbound.Protocol == model.VLESS {
		hasVisionFlow := false
		for _, c := range settingsClients {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			if flow, _ := cm["flow"].(string); flow == "xtls-rprx-vision" {
				hasVisionFlow = true
				break
			}
		}
		if !hasVisionFlow {
			delete(oldSettings, "testseed")
		}
	}

	newSettings, err := json.MarshalIndent(oldSettings, "", "  ")
	if err != nil {
		return false, err
	}

	oldInbound.Settings = string(newSettings)
	db := database.GetDB()
	var tx *gorm.DB
	usesOuterTxNM := outerTx != nil
	if usesOuterTxNM {
		tx = outerTx
	} else {
		tx = db.Begin()
	}

	markDirty := false
	defer func() {
		if err != nil {
			if !usesOuterTxNM {
				tx.Rollback()
			}
			return
		}
		if !usesOuterTxNM {
			tx.Commit()
		}
		if markDirty && oldInbound.NodeID != nil {
			if dErr := (&NodeService{}).MarkNodeDirty(*oldInbound.NodeID); dErr != nil {
				logger.Warning("mark node dirty failed:", dErr)
			}
		}
	}()

	if len(clients[0].Email) > 0 {
		if len(oldEmail) > 0 {
			emailUnchanged := strings.EqualFold(oldEmail, clients[0].Email)
			targetExists := int64(0)
			if !emailUnchanged {
				if err = tx.Model(xray.ClientTraffic{}).Where("email = ?", clients[0].Email).Count(&targetExists).Error; err != nil {
					return false, err
				}
			}
			oldProxyEmail := mtprotoProxyLabel(oldEmail, data.Id)
			newProxyEmail := mtprotoProxyLabel(clients[0].Email, data.Id)
			if emailUnchanged || targetExists == 0 {
				err = inboundSvc.UpdateClientStat(tx, oldProxyEmail, &clients[0])
				if err != nil {
					return false, err
				}
				err = inboundSvc.UpdateClientIPs(tx, oldProxyEmail, newProxyEmail)
				if err != nil {
					return false, err
				}
			} else {
				stillUsed, sErr := inboundSvc.emailUsedByOtherInbounds(oldProxyEmail, data.Id)
				if sErr != nil {
					return false, sErr
				}
				if !stillUsed {
					if err = inboundSvc.DelClientStat(tx, oldProxyEmail); err != nil {
						return false, err
					}
					if err = inboundSvc.DelClientIPs(tx, oldProxyEmail); err != nil {
						return false, err
					}
				}
				if err = inboundSvc.UpdateClientStat(tx, newProxyEmail, &clients[0]); err != nil {
					return false, err
				}
			}
		} else {
			inboundSvc.AddClientStat(tx, data.Id, &clients[0])
		}
	} else {
		stillUsed, err := inboundSvc.emailUsedByOtherInbounds(oldEmail, data.Id)
		if err != nil {
			return false, err
		}
		if !stillUsed {
			err = inboundSvc.DelClientStat(tx, oldEmail)
			if err != nil {
				return false, err
			}
			err = inboundSvc.DelClientIPs(tx, oldEmail)
			if err != nil {
				return false, err
			}
		}
	}
	needRestart := false
	if len(oldEmail) > 0 {
		rt, push, dirty, perr := inboundSvc.nodePushPlan(oldInbound)
		if perr != nil {
			err = perr
			return false, err
		}
		if dirty {
			markDirty = true
		}
		if oldInbound.NodeID == nil {
			if !push {
				needRestart = true
			} else {
				if oldClients[clientIndex].Enable {
					err1 := rt.RemoveUser(context.Background(), oldInbound, oldEmail)
					if err1 == nil {
						logger.Debug("Old client deleted on", rt.Name(), ":", oldEmail)
					} else if strings.Contains(err1.Error(), fmt.Sprintf("User %s not found.", oldEmail)) {
						logger.Debug("User is already deleted. Nothing to do more...")
					} else {
						logger.Debug("Error in deleting client on", rt.Name(), ":", err1)
						needRestart = true
					}
				}
				if clients[0].Enable {
					cipher := ""
					if oldInbound.Protocol == "shadowsocks" {
						cipher = oldSettings["method"].(string)
					}
					err1 := rt.AddUser(context.Background(), oldInbound, map[string]any{
						"email":    clients[0].Email,
						"id":       clients[0].ID,
						"security": clients[0].Security,
						"flow":     clients[0].Flow,
						"auth":     clients[0].Auth,
						"password": clients[0].Password,
						"cipher":   cipher,
					})
					if err1 == nil {
						logger.Debug("Client edited on", rt.Name(), ":", clients[0].Email)
					} else {
						logger.Debug("Error in adding client on", rt.Name(), ":", err1)
						needRestart = true
					}
				}
			}
		} else if push {
			if err1 := rt.UpdateUser(context.Background(), oldInbound, oldEmail, clients[0]); err1 != nil {
				logger.Warning("Error in updating client on", rt.Name(), ":", err1)
				markDirty = true
			}
		}
	} else {
		logger.Debug("Client old email not found")
		needRestart = true
	}
	if err = tx.Save(oldInbound).Error; err != nil {
		return false, err
	}
	finalClients, gcErr := inboundSvc.GetClients(oldInbound)
	if gcErr != nil {
		err = gcErr
		return false, err
	}
	if err = s.SyncInbound(tx, oldInbound.Id, finalClients); err != nil {
		return false, err
	}
	return needRestart, nil
}

func (s *ClientService) DelInboundClientByEmail(inboundSvc *InboundService, inboundId int, email string, keepTraffic bool) (bool, error) {
	defer lockInbound(inboundId).Unlock()

	oldInbound, err := inboundSvc.GetInbound(inboundId)
	if err != nil {
		logger.Error("Load Old Data Error")
		return false, err
	}

	var settings map[string]any
	if err := json.Unmarshal([]byte(oldInbound.Settings), &settings); err != nil {
		return false, err
	}

	needApiDel := false
	found := false
	db := database.GetDB()

	if oldInbound.Protocol == model.MTProto {
		// MTProto: remove from secrets/secretMeta instead of clients.
		found = mtprotoRemoveSecretFromSettings(settings, email)
		needApiDel = true // MTProto secrets are always "enabled" (managed by mtg)
	} else {
		interfaceClients, ok := settings["clients"].([]any)
		if !ok {
			return false, common.NewError("invalid clients format in inbound settings")
		}

		var newClients []any
		for _, client := range interfaceClients {
			c, ok := client.(map[string]any)
			if !ok {
				continue
			}
			if cEmail, ok := c["email"].(string); ok && cEmail == email {
				found = true
				needApiDel, _ = c["enable"].(bool)
			} else {
				newClients = append(newClients, client)
			}
		}

		if !found {
			return false, fmt.Errorf("%w for email: %s", ErrClientNotInInbound, email)
		}
		newClients = compactOrphans(db, newClients)
		if newClients == nil {
			newClients = []any{}
		}
		settings["clients"] = newClients
	}

	if !found {
		return false, fmt.Errorf("%w for email: %s", ErrClientNotInInbound, email)
	}
	newSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return false, err
	}
	oldInbound.Settings = string(newSettings)

	emailShared, err := inboundSvc.emailUsedByOtherInbounds(email, inboundId)
	if err != nil {
		return false, err
	}

	if !emailShared && !keepTraffic {
		if err := inboundSvc.DelClientIPs(db, email); err != nil {
			logger.Error("Error in delete client IPs")
			return false, err
		}
	}

	needRestart := false
	markDirty := false

	if len(email) > 0 && !emailShared {
		if !keepTraffic {
			traffic, err := inboundSvc.GetClientTrafficByEmail(email)
			if err != nil {
				return false, err
			}
			if traffic != nil {
				if err := inboundSvc.DelClientStat(db, email); err != nil {
					logger.Error("Delete stats Data Error")
					return false, err
				}
			}
			// Also clean up the dedicated MTProto traffic row for this
			// (inboundId, email) pair so orphaned rows don't accumulate.
			if oldInbound.Protocol == model.MTProto {
				db.Where("inbound_id = ? AND email = ?", inboundId, email).Delete(&model.MtprotoClientTraffic{})
			}
		}

		if needApiDel {
			rt, push, dirty, perr := inboundSvc.nodePushPlan(oldInbound)
			if perr != nil {
				return false, perr
			}
			if dirty {
				markDirty = true
			}
			if oldInbound.NodeID == nil {
				if !push {
					needRestart = true
				} else if err1 := rt.RemoveUser(context.Background(), oldInbound, email); err1 == nil {
					logger.Debug("Client deleted on", rt.Name(), ":", email)
					needRestart = false
				} else if strings.Contains(err1.Error(), fmt.Sprintf("User %s not found.", email)) {
					logger.Debug("User is already deleted. Nothing to do more...")
				} else {
					logger.Debug("Error in deleting client on", rt.Name(), ":", email)
					needRestart = true
				}
			} else if push {
				if err1 := rt.DeleteUser(context.Background(), oldInbound, email); err1 != nil {
					logger.Warning("Error in deleting client on", rt.Name(), ":", err1)
					markDirty = true
				}
			}
		}
	}

	if err := db.Save(oldInbound).Error; err != nil {
		return false, err
	}
	finalClients, gcErr := inboundSvc.GetClients(oldInbound)
	if gcErr != nil {
		return false, gcErr
	}
	if err := s.SyncInbound(db, inboundId, finalClients); err != nil {
		return false, err
	}
	if markDirty && oldInbound.NodeID != nil {
		if dErr := (&NodeService{}).MarkNodeDirty(*oldInbound.NodeID); dErr != nil {
			logger.Warning("mark node dirty failed:", dErr)
		}
	}
	return needRestart, nil
}

func (s *ClientService) SetClientTelegramUserID(inboundSvc *InboundService, trafficId int, tgId int64) (bool, error) {
	traffic, inbound, err := inboundSvc.GetClientInboundByTrafficID(trafficId)
	if err != nil {
		return false, err
	}
	if inbound == nil {
		return false, common.NewError("Inbound Not Found For Traffic ID:", trafficId)
	}

	clientEmail := traffic.Email

	oldClients, err := inboundSvc.GetClients(inbound)
	if err != nil {
		return false, err
	}

	found := false
	for _, oldClient := range oldClients {
		if oldClient.Email == clientEmail {
			found = true
			break
		}
	}

	if !found {
		return false, common.NewError("Client Not Found For Email:", clientEmail)
	}

	var settings map[string]any
	err = json.Unmarshal([]byte(inbound.Settings), &settings)
	if err != nil {
		return false, err
	}
	clients := settings["clients"].([]any)
	var newClients []any
	for client_index := range clients {
		c := clients[client_index].(map[string]any)
		if c["email"] == clientEmail {
			c["tgId"] = tgId
			c["updated_at"] = time.Now().Unix() * 1000
			newClients = append(newClients, any(c))
		}
	}
	settings["clients"] = newClients
	modifiedSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return false, err
	}
	inbound.Settings = string(modifiedSettings)
	needRestart, err := s.UpdateInboundClient(inboundSvc, inbound, clientEmail)
	return needRestart, err
}

func (s *ClientService) CheckIsEnabledByEmail(inboundSvc *InboundService, clientEmail string) (bool, error) {
	_, inbound, err := inboundSvc.GetClientInboundByEmail(clientEmail)
	if err != nil {
		return false, err
	}
	if inbound == nil {
		return false, common.NewError("Inbound Not Found For Email:", clientEmail)
	}

	clients, err := inboundSvc.GetClients(inbound)
	if err != nil {
		return false, err
	}

	isEnable := false

	for _, client := range clients {
		if client.Email == clientEmail {
			isEnable = client.Enable
			break
		}
	}

	return isEnable, err
}

func (s *ClientService) ToggleClientEnableByEmail(inboundSvc *InboundService, clientEmail string) (bool, bool, error) {
	_, inbound, err := inboundSvc.GetClientInboundByEmail(clientEmail)
	if err != nil {
		return false, false, err
	}
	if inbound == nil {
		return false, false, common.NewError("Inbound Not Found For Email:", clientEmail)
	}

	oldClients, err := inboundSvc.GetClients(inbound)
	if err != nil {
		return false, false, err
	}

	found := false
	clientOldEnabled := false

	for _, oldClient := range oldClients {
		if oldClient.Email == clientEmail {
			found = true
			clientOldEnabled = oldClient.Enable
			break
		}
	}

	if !found {
		return false, false, common.NewError("Client Not Found For Email:", clientEmail)
	}

	var settings map[string]any
	err = json.Unmarshal([]byte(inbound.Settings), &settings)
	if err != nil {
		return false, false, err
	}
	clients := settings["clients"].([]any)
	var newClients []any
	for client_index := range clients {
		c := clients[client_index].(map[string]any)
		if c["email"] == clientEmail {
			c["enable"] = !clientOldEnabled
			c["updated_at"] = time.Now().Unix() * 1000
			newClients = append(newClients, any(c))
		}
	}
	settings["clients"] = newClients
	modifiedSettings, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return false, false, err
	}
	inbound.Settings = string(modifiedSettings)

	needRestart, err := s.UpdateInboundClient(inboundSvc, inbound, clientEmail)
	if err != nil {
		return false, needRestart, err
	}

	return !clientOldEnabled, needRestart, nil
}

func (s *ClientService) SetClientEnableByEmail(inboundSvc *InboundService, clientEmail string, enable bool) (bool, bool, error) {
	current, err := s.CheckIsEnabledByEmail(inboundSvc, clientEmail)
	if err != nil {
		return false, false, err
	}
	if current == enable {
		return false, false, nil
	}
	newEnabled, needRestart, err := s.ToggleClientEnableByEmail(inboundSvc, clientEmail)
	if err != nil {
		return false, needRestart, err
	}
	return newEnabled == enable, needRestart, nil
}

// applyClientFieldByEmail loads the inbound currently hosting clientEmail,
// confirms the client exists, applies mutate to the matching client (plus a
// refreshed updated_at), and hands a single-client update payload to
// UpdateInboundClient. The rebuilt clients array intentionally contains only
// the matched client — that is the input contract UpdateInboundClient expects
// (clients[0] is the new data; clientEmail locates the row to replace). It
// backs the single-field by-email setters below.
// applyClientFieldByEmail mutates a client field on every inbound the email is
// attached to. A multi-inbound client is one logical identity: patching only
// the first inbound's JSON would leave the siblings stale, and the next
// SyncInbound over a stale sibling would revert the edit in the normalized
// records (#5039).
func (s *ClientService) applyClientFieldByEmail(inboundSvc *InboundService, clientEmail string, mutate func(c map[string]any)) (bool, error) {
	inboundIds, err := s.GetInboundIdsForEmail(database.GetDB(), clientEmail)
	if err != nil {
		return false, err
	}
	if len(inboundIds) == 0 {
		// Legacy fallback for clients that only live in the inbound JSON and
		// were never normalized into client_inbounds.
		_, inbound, gErr := inboundSvc.GetClientInboundByEmail(clientEmail)
		if gErr != nil {
			return false, gErr
		}
		if inbound == nil {
			return false, common.NewError("Inbound Not Found For Email:", clientEmail)
		}
		inboundIds = []int{inbound.Id}
	}

	needRestart := false
	found := false
	for _, ibId := range inboundIds {
		inbound, gErr := inboundSvc.GetInbound(ibId)
		if gErr != nil {
			return needRestart, gErr
		}

		var settings map[string]any
		if uErr := json.Unmarshal([]byte(inbound.Settings), &settings); uErr != nil {
			return needRestart, uErr
		}
		clients, _ := settings["clients"].([]any)
		// UpdateInboundClient expects a single-client payload, so keep only the
		// matching entry in the scratch copy; it splices the result back into
		// the inbound's full client list itself.
		var newClients []any
		for client_index := range clients {
			c, ok := clients[client_index].(map[string]any)
			if !ok {
				continue
			}
			if c["email"] == clientEmail {
				mutate(c)
				c["updated_at"] = time.Now().Unix() * 1000
				newClients = append(newClients, any(c))
			}
		}
		if len(newClients) == 0 {
			continue
		}
		found = true
		settings["clients"] = newClients
		modifiedSettings, mErr := json.MarshalIndent(settings, "", "  ")
		if mErr != nil {
			return needRestart, mErr
		}
		inbound.Settings = string(modifiedSettings)
		nr, uErr := s.UpdateInboundClient(inboundSvc, inbound, clientEmail)
		if uErr != nil {
			return needRestart, uErr
		}
		needRestart = needRestart || nr
	}

	if !found {
		return needRestart, common.NewError("Client Not Found For Email:", clientEmail)
	}
	return needRestart, nil
}

func (s *ClientService) ResetClientIpLimitByEmail(inboundSvc *InboundService, clientEmail string, count int) (bool, error) {
	return s.applyClientFieldByEmail(inboundSvc, clientEmail, func(c map[string]any) {
		c["limitIp"] = count
	})
}

func (s *ClientService) ResetClientExpiryTimeByEmail(inboundSvc *InboundService, clientEmail string, expiry_time int64) (bool, error) {
	return s.applyClientFieldByEmail(inboundSvc, clientEmail, func(c map[string]any) {
		c["expiryTime"] = expiry_time
	})
}

func (s *ClientService) ResetClientTrafficLimitByEmail(inboundSvc *InboundService, clientEmail string, totalGB int) (bool, error) {
	if totalGB < 0 {
		return false, common.NewError("totalGB must be >= 0")
	}
	return s.applyClientFieldByEmail(inboundSvc, clientEmail, func(c map[string]any) {
		c["totalGB"] = totalGB * 1024 * 1024 * 1024
	})
}
