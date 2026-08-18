package service

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/util/common"
	"github.com/mhsanaei/3x-ui/v3/internal/util/random"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
)

func hasForbiddenClientChar(s string) bool {
	for _, r := range s {
		if r == '/' || r == '\\' || r == ' ' || r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateClientEmail(email string) error {
	if hasForbiddenClientChar(email) {
		return common.NewError("client email contains an invalid character:", email)
	}
	return nil
}

func validateClientSubID(subID string) error {
	if hasForbiddenClientChar(subID) {
		return common.NewError("client subId contains an invalid character:", subID)
	}
	return nil
}

func (s *ClientService) Create(inboundSvc *InboundService, payload *ClientCreatePayload) (needRestart bool, err error) {
	if payload == nil {
		return false, common.NewError("empty payload")
	}
	client := payload.Client
	if strings.TrimSpace(client.Email) == "" {
		return false, common.NewError("client email is required")
	}
	if vErr := validateClientEmail(client.Email); vErr != nil {
		return false, vErr
	}
	if vErr := validateClientSubID(client.SubID); vErr != nil {
		return false, vErr
	}
	if len(payload.InboundIds) == 0 {
		return false, common.NewError("at least one inbound is required")
	}

	if client.SubID == "" {
		client.SubID = uuid.NewString()
	}
	if !client.Enable {
		client.Enable = true
	}
	now := time.Now().UnixMilli()
	if client.CreatedAt == 0 {
		client.CreatedAt = now
	}
	client.UpdatedAt = now

	existing := &model.ClientRecord{}
	err = database.GetDB().Where("email = ?", client.Email).First(existing).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return false, err
	}
	emailTaken := !errors.Is(err, gorm.ErrRecordNotFound)
	if emailTaken {
		if existing.SubID == "" || existing.SubID != client.SubID {
			return false, common.NewError("email already in use:", client.Email)
		}
	}

	if client.SubID != "" {
		var subTaken int64
		if err = database.GetDB().Model(&model.ClientRecord{}).
			Where("sub_id = ? AND email <> ?", client.SubID, client.Email).
			Count(&subTaken).Error; err != nil {
			return false, err
		}
		if subTaken > 0 {
			return false, common.NewError("subId already in use:", client.SubID)
		}
	}

	// Wrap the entire multi-inbound loop in a single DB transaction so that
	// either ALL requested inbound attachments succeed and commit together,
	// or NONE of them do and the whole client creation is rolled back cleanly.
	// Without this, a failure on the Nth inbound leaves the first N-1
	// inbounds already committed — a broken half-attached state.
	db := database.GetDB()
	tx := db.Begin()
	defer func() {
		if err != nil {
			tx.Rollback()
			return
		}
		tx.Commit()
	}()
	// Clear any pre-transaction error so the deferred closure only reacts
	// to errors that occur within the transaction scope.
	err = nil

	for _, ibId := range payload.InboundIds {
		inbound, getErr := inboundSvc.GetInbound(ibId)
		if getErr != nil {
			err = getErr
			return needRestart, err
		}
		if err = s.fillProtocolDefaults(&client, inbound); err != nil {
			return needRestart, err
		}
		var settingsPayload []byte
		var mErr error
		if inbound.Protocol == model.MTProto {
			// MTProto: always regenerate the secret per inbound so each
			// attached inbound gets a domain-correct FakeTLS secret.
			// fillProtocolDefaults only fires when Password is empty, which
			// may not be the case for the 2nd+ inbound in the loop.
			fakeTlsDomain := "www.cloudflare.com"
			if inbound.Settings != "" {
				var st map[string]any
				if json.Unmarshal([]byte(inbound.Settings), &st) == nil {
					if d, _ := st["fakeTlsDomain"].(string); d != "" {
						fakeTlsDomain = d
					}
				}
			}
			client.Password = model.GenerateFakeTLSSecret(fakeTlsDomain)
			stub := map[string]any{}
			var mtprotoGB int64
			if client.MTProtoTotalGB != nil {
				mtprotoGB = *client.MTProtoTotalGB
			}
			mtprotoAddSecretToSettings(stub, mtprotoProxyLabel(client.Email, ibId), client.Password, mtprotoGB, client.Group, client.SubID)
			settingsPayload, mErr = json.Marshal(stub)
		} else {
			settingsPayload, mErr = json.Marshal(map[string][]model.Client{"clients": {clientWithInboundFlow(client, inbound)}})
		}
		if mErr != nil {
			err = mErr
			return needRestart, err
		}
		nr, addErr := s.addInboundClient(inboundSvc, &model.Inbound{
			Id:       ibId,
			Protocol: inbound.Protocol,
			Settings: string(settingsPayload),
		}, nil, tx)
		if addErr != nil {
			err = addErr
			return needRestart, err
		}
		if nr {
			needRestart = true
		}
	}
	return needRestart, nil
}

func (s *ClientService) fillProtocolDefaults(c *model.Client, ib *model.Inbound) error {
	switch ib.Protocol {
	case model.VMESS, model.VLESS:
		if c.ID == "" {
			c.ID = uuid.NewString()
		}
	case model.Trojan:
		if c.Password == "" {
			c.Password = strings.ReplaceAll(uuid.NewString(), "-", "")
		}
	case model.Shadowsocks:
		method := shadowsocksMethodFromSettings(ib.Settings)
		if c.Password == "" || !validShadowsocksClientKey(method, c.Password) {
			c.Password = randomShadowsocksClientKey(method)
		}
	case model.Hysteria:
		if c.Auth == "" {
			c.Auth = strings.ReplaceAll(uuid.NewString(), "-", "")
		}
	case model.MTProto:
		if c.Password == "" {
			fakeTlsDomain := "www.cloudflare.com"
			if ib.Settings != "" {
				var st map[string]any
				if json.Unmarshal([]byte(ib.Settings), &st) == nil {
					if d, _ := st["fakeTlsDomain"].(string); d != "" {
						fakeTlsDomain = d
					}
				}
			}
			c.Password = model.GenerateFakeTLSSecret(fakeTlsDomain)
		}
	}
	return nil
}

func clientWithInboundFlow(c model.Client, ib *model.Inbound) model.Client {
	if !inboundCanEnableTlsFlow(string(ib.Protocol), ib.StreamSettings, ib.Settings) {
		c.Flow = ""
	}
	return c
}

func shadowsocksMethodFromSettings(settings string) string {
	if settings == "" {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(settings), &m); err != nil {
		return ""
	}
	method, _ := m["method"].(string)
	return method
}

func randomShadowsocksClientKey(method string) string {
	if n := shadowsocksKeyBytes(method); n > 0 {
		return random.Base64Bytes(n)
	}
	return strings.ReplaceAll(uuid.NewString(), "-", "")
}

func validShadowsocksClientKey(method, key string) bool {
	n := shadowsocksKeyBytes(method)
	if n == 0 {
		return key != ""
	}
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return false
	}
	return len(decoded) == n
}

func shadowsocksKeyBytes(method string) int {
	switch method {
	case "2022-blake3-aes-128-gcm":
		return 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		return 32
	}
	return 0
}

func applyShadowsocksClientMethod(clients []any, settings map[string]any) {
	method, _ := settings["method"].(string)
	is2022 := strings.HasPrefix(method, "2022-blake3-")
	for i := range clients {
		cm, ok := clients[i].(map[string]any)
		if !ok {
			continue
		}
		if is2022 {
			if _, hasKey := cm["method"]; hasKey {
				delete(cm, "method")
				clients[i] = cm
			}
			continue
		}
		if method == "" {
			continue
		}
		if existing, _ := cm["method"].(string); existing != "" {
			continue
		}
		cm["method"] = method
		clients[i] = cm
	}
}

func (s *ClientService) Update(inboundSvc *InboundService, id int, updated model.Client, inboundFilter ...int) (needRestart bool, err error) {
	existing, err := s.GetByID(id)
	if err != nil {
		return false, err
	}
	inboundIds, err := s.GetInboundIdsForRecord(id)
	if err != nil {
		return false, err
	}
	if len(inboundFilter) > 0 {
		allow := make(map[int]struct{}, len(inboundFilter))
		for _, fid := range inboundFilter {
			allow[fid] = struct{}{}
		}
		filtered := inboundIds[:0:0]
		for _, ibId := range inboundIds {
			if _, ok := allow[ibId]; ok {
				filtered = append(filtered, ibId)
			}
		}
		inboundIds = filtered
	}

	if strings.TrimSpace(updated.Email) == "" {
		return false, common.NewError("client email is required")
	}
	if err := validateClientEmail(updated.Email); err != nil {
		return false, err
	}
	if err := validateClientSubID(updated.SubID); err != nil {
		return false, err
	}
	if updated.SubID == "" {
		updated.SubID = existing.SubID
	}
	if updated.SubID == "" {
		updated.SubID = uuid.NewString()
	}
	updated.UpdatedAt = time.Now().UnixMilli()
	if updated.CreatedAt == 0 {
		updated.CreatedAt = existing.CreatedAt
	}

	// Preserve existing credentials when the caller omits them, so a partial
	// update (e.g. only changing traffic/expiry) doesn't silently rotate the
	// client's UUID/password/auth via fillProtocolDefaults. Supplying a new
	// value still rotates it intentionally.
	//
	// Track whether the caller explicitly passed a password — this is used
	// later in the MTProto branch to distinguish intentional secret rotation
	// from the preservation fallback (which reads the shared ClientRecord.Password
	// that may belong to a completely different protocol's inbound).
	callerSuppliedPassword := updated.Password != ""
	if updated.ID == "" {
		updated.ID = existing.UUID
	}
	if updated.Password == "" {
		updated.Password = existing.Password
	}
	if updated.Auth == "" {
		updated.Auth = existing.Auth
	}

	if updated.Email != existing.Email {
		var collisionCount int64
		if err := database.GetDB().Model(&model.ClientRecord{}).
			Where("email = ? AND id <> ?", updated.Email, id).
			Count(&collisionCount).Error; err != nil {
			return false, err
		}
		if collisionCount > 0 {
			return false, common.NewError("Duplicate email:", updated.Email)
		}
		if err := database.GetDB().Model(&model.ClientRecord{}).
			Where("id = ?", id).
			Update("email", updated.Email).Error; err != nil {
			return false, err
		}
	}

	if updated.SubID != "" {
		var subCollision int64
		if err := database.GetDB().Model(&model.ClientRecord{}).
			Where("sub_id = ? AND id <> ?", updated.SubID, id).
			Count(&subCollision).Error; err != nil {
			return false, err
		}
		if subCollision > 0 {
			return false, common.NewError("Duplicate subId:", updated.SubID)
		}
	}

	// Wrap in a single transaction for atomicity — same as Create().
	db := database.GetDB()
	tx := db.Begin()
	defer func() {
		if err != nil {
			tx.Rollback()
			return
		}
		tx.Commit()
	}()
	// Clear any pre-transaction error so the deferred closure only reacts
	// to errors that occur within the transaction scope.
	err = nil

	for _, ibId := range inboundIds {
		inbound, getErr := inboundSvc.GetInbound(ibId)
		if getErr != nil {
			if errors.Is(getErr, gorm.ErrRecordNotFound) {
				if err = database.GetDB().
					Where("client_id = ? AND inbound_id = ?", id, ibId).
					Delete(&model.ClientInbound{}).Error; err != nil {
					return needRestart, err
				}
				continue
			}
			err = getErr
			return needRestart, err
		}
		if existing.Email == "" {
			continue
		}
		if err = s.fillProtocolDefaults(&updated, inbound); err != nil {
			return needRestart, err
		}
		var settingsPayload []byte
		var mErr error
		if inbound.Protocol == model.MTProto {
			// MTProto: build settings with secrets/secretMeta, not clients.
			// The FakeTLS secret lives in the inbound's own settings JSON,
			// NOT in the shared ClientRecord.Password column (which stores
			// Trojan/Shadowsocks passwords for other inbounds attached to
			// the same client).  Read the current secret from the inbound
			// settings directly so we never accidentally overwrite it with
			// an unrelated protocol's password.
			stub := map[string]any{}
			if inbound.Settings != "" {
				_ = json.Unmarshal([]byte(inbound.Settings), &stub)
				if stub == nil {
					stub = make(map[string]any)
				}
			}
			// Determine the actual secret to use: read the current one
			// from this inbound's settings, then apply the caller's
			// rotation only if they explicitly supplied a non-empty
			// password (intentional secret regeneration).
			currentSecret := ""
			if secretsArr, ok := stub["secrets"].([]any); ok {
				oldLabel := mtprotoProxyLabel(existing.Email, ibId)
				for _, raw := range secretsArr {
					entry, ok := raw.(map[string]any)
					if !ok {
						continue
					}
					if lbl, _ := entry["label"].(string); lbl == oldLabel {
						currentSecret, _ = entry["secret"].(string)
						break
					}
				}
			}
			// Defensive guard: if the existing secret was not found in
			// the inbound's settings AND the caller did not explicitly
			// supply a new password, do NOT call mtprotoUpdateSecretInSettings
			// — it would unconditionally write entry["secret"] = newSecret
			// with an empty string, silently wiping the client's real
			// FakeTLS secret.  Skip this inbound entirely.
			if currentSecret == "" && !callerSuppliedPassword {
				logger.Warningf("Update: could not find existing MTProto secret for label %q on inbound %d, skipping to avoid wiping it", mtprotoProxyLabel(existing.Email, ibId), ibId)
				continue
			}
			// Only use updated.Password if the caller explicitly set it
			// (non-empty) — that means an intentional rotation.  If the
			// caller left it empty, the fillProtocolDefaults guard
			// (c.Password == "") already preserved existing.Password into
			// updated.Password, but that value comes from the shared
			// ClientRecord.Password and may belong to a completely
			// different protocol's inbound — so ignore it and keep the
			// real per-inbound secret we just read.
			secretToWrite := currentSecret
			if callerSuppliedPassword {
				secretToWrite = updated.Password
			}
			// Use an explicit signal of intent instead of inferring from the
			// numeric value.  When MTProtoTotalGB is nil the caller did not
			// provide the field at all — preserve the existing secretMeta
			// value.  When it is non-nil (including explicitly 0) the caller
			// intentionally set it — write through unconditionally.
			totalGBToWrite := int64(0)
			if updated.MTProtoTotalGB != nil {
				totalGBToWrite = *updated.MTProtoTotalGB
			} else {
				// Not provided — preserve existing secretMeta value.
				if existingMeta, ok := stub["secretMeta"].(map[string]any); ok {
					oldLabel := mtprotoProxyLabel(existing.Email, ibId)
					if metaEntry, ok2 := existingMeta[oldLabel].(map[string]any); ok2 {
						if storedGB, _ := metaEntry["totalGB"].(float64); storedGB > 0 {
							totalGBToWrite = int64(storedGB)
						}
					}
				}
			}
			mtprotoUpdateSecretInSettings(stub, mtprotoProxyLabel(existing.Email, ibId), mtprotoProxyLabel(updated.Email, ibId), secretToWrite, totalGBToWrite, updated.Group, updated.SubID)
			settingsPayload, mErr = json.Marshal(stub)
		} else {
			settingsPayload, mErr = json.Marshal(map[string][]model.Client{"clients": {clientWithInboundFlow(updated, inbound)}})
		}
		if mErr != nil {
			err = mErr
			return needRestart, err
		}
		nr, upErr := s.updateInboundClient(inboundSvc, &model.Inbound{
			Id:       ibId,
			Protocol: inbound.Protocol,
			Settings: string(settingsPayload),
		}, existing.Email, tx)
		if upErr != nil {
			err = upErr
			return needRestart, err
		}
		if nr {
			needRestart = true
		}
	}

	reverseStr := ""
	if updated.Reverse != nil && strings.TrimSpace(updated.Reverse.Tag) != "" {
		if b, mErr := json.Marshal(updated.Reverse); mErr == nil {
			reverseStr = string(b)
		}
	}
	if err = tx.Model(&model.ClientRecord{}).
		Where("id = ?", id).
		Update("reverse", reverseStr).Error; err != nil {
		return needRestart, err
	}

	if err = tx.Model(&model.ClientRecord{}).
		Where("id = ?", id).
		UpdateColumn("updated_at", time.Now().UnixMilli()).Error; err != nil {
		return needRestart, err
	}
	return needRestart, nil
}

func (s *ClientService) Delete(inboundSvc *InboundService, id int, keepTraffic bool) (bool, error) {
	existing, err := s.GetByID(id)
	if err != nil {
		return false, err
	}
	tombstoneClientEmail(existing.Email)

	inboundIds, err := s.GetInboundIdsForRecord(id)
	if err != nil {
		return false, err
	}

	needRestart := false
	for _, ibId := range inboundIds {
		if _, getErr := inboundSvc.GetInbound(ibId); getErr != nil {
			if errors.Is(getErr, gorm.ErrRecordNotFound) {
				continue
			}
			return needRestart, getErr
		}

		// Always delete by email — the client's stable identity. This removes
		// every matching entry from the inbound's settings even when the stored
		// credential (UUID/password/auth) drifted from the inbound JSON, or a
		// duplicate entry with the same email exists.
		if existing.Email == "" {
			continue
		}
		nr, delErr := s.DelInboundClientByEmail(inboundSvc, ibId, existing.Email, false)
		if delErr != nil {
			// The client is already absent from this inbound (data drift or a
			// retried delete). Skip it — deletion stays idempotent.
			if errors.Is(delErr, ErrClientNotInInbound) {
				continue
			}
			return needRestart, delErr
		}
		if nr {
			needRestart = true
		}
	}

	db := database.GetDB()
	if err := db.Where("client_id = ?", id).Delete(&model.ClientInbound{}).Error; err != nil {
		return needRestart, err
	}
	if !keepTraffic && existing.Email != "" {
		if err := db.Where("email = ?", existing.Email).Delete(&xray.ClientTraffic{}).Error; err != nil {
			return needRestart, err
		}
		if err := clearGlobalTraffic(db, existing.Email); err != nil {
			return needRestart, err
		}
		if err := db.Where("client_email = ?", existing.Email).Delete(&model.InboundClientIps{}).Error; err != nil {
			return needRestart, err
		}
	}
	if err := db.Delete(&model.ClientRecord{}, id).Error; err != nil {
		return needRestart, err
	}
	return needRestart, nil
}

func (s *ClientService) Attach(inboundSvc *InboundService, id int, inboundIds []int) (needRestart bool, err error) {
	existing, err := s.GetByID(id)
	if err != nil {
		return false, err
	}
	currentIds, err := s.GetInboundIdsForRecord(id)
	if err != nil {
		return false, err
	}
	have := make(map[int]struct{}, len(currentIds))
	for _, x := range currentIds {
		have[x] = struct{}{}
	}

	clientWire := existing.ToClient()
	flow, ffErr := s.EffectiveFlow(nil, id)
	if ffErr != nil {
		return false, ffErr
	}
	clientWire.Flow = flow
	clientWire.UpdatedAt = time.Now().UnixMilli()

	// Wrap in a single transaction for atomicity — same as Create().
	db := database.GetDB()
	tx := db.Begin()
	defer func() {
		if err != nil {
			tx.Rollback()
			return
		}
		tx.Commit()
	}()
	// Clear any pre-transaction error so the deferred closure only reacts
	// to errors that occur within the transaction scope.
	err = nil

	for _, ibId := range inboundIds {
		if _, attached := have[ibId]; attached {
			continue
		}
		inbound, getErr := inboundSvc.GetInbound(ibId)
		if getErr != nil {
			err = getErr
			return needRestart, err
		}
		copyClient := *clientWire
		if err = s.fillProtocolDefaults(&copyClient, inbound); err != nil {
			return needRestart, err
		}
		var settingsPayload []byte
		var mErr error
		if inbound.Protocol == model.MTProto {
			// Always regenerate a fresh domain-correct FakeTLS secret for
			// THIS inbound, even if the client already had a Password from
			// a previously-attached inbound.  Each MTProto inbound has its
			// own fakeTlsDomain, so the secret must be regenerated per-inbound.
			fakeTlsDomain := "www.cloudflare.com"
			if inbound.Settings != "" {
				var st map[string]any
				if json.Unmarshal([]byte(inbound.Settings), &st) == nil {
					if d, _ := st["fakeTlsDomain"].(string); d != "" {
						fakeTlsDomain = d
					}
				}
			}
			copyClient.Password = model.GenerateFakeTLSSecret(fakeTlsDomain)
			// Inherit the existing MTProto quota from any other inbound
			// this client is already attached to, so a fresh attachment
			// doesn't silently default to unlimited. nil means the client
			// has no MTProto secret anywhere yet (first attachment) — in
			// that case fall back to the client's own overall quota rather
			// than writing 0/unlimited.
			inheritedGB := int64(0)
			if v := s.GetMtprotoTotalGBForClient(currentIds, copyClient.Email); v != nil {
				inheritedGB = *v
			} else if copyClient.TotalGB > 0 {
				inheritedGB = copyClient.TotalGB
			}
			stub := map[string]any{}
			mtprotoAddSecretToSettings(stub, mtprotoProxyLabel(copyClient.Email, ibId), copyClient.Password, inheritedGB, copyClient.Group, copyClient.SubID)
			settingsPayload, mErr = json.Marshal(stub)
		} else {
			settingsPayload, mErr = json.Marshal(map[string][]model.Client{"clients": {clientWithInboundFlow(copyClient, inbound)}})
		}
		if mErr != nil {
			err = mErr
			return needRestart, err
		}
		nr, addErr := s.addInboundClient(inboundSvc, &model.Inbound{
			Id:       ibId,
			Protocol: inbound.Protocol,
			Settings: string(settingsPayload),
		}, nil, tx)
		if addErr != nil {
			err = addErr
			return needRestart, err
		}
		if nr {
			needRestart = true
		}
	}
	return needRestart, nil
}

func (s *ClientService) CreateOne(inboundSvc *InboundService, inboundId int, client model.Client) (bool, error) {
	return s.Create(inboundSvc, &ClientCreatePayload{
		Client:     client,
		InboundIds: []int{inboundId},
	})
}

func (s *ClientService) DetachByEmail(inboundSvc *InboundService, inboundId int, email string) (bool, error) {
	if email == "" {
		return false, common.NewError("client email is required")
	}
	rec, err := s.GetRecordByEmail(nil, email)
	if err != nil {
		return false, err
	}
	return s.Detach(inboundSvc, rec.Id, []int{inboundId})
}

func (s *ClientService) AttachByEmail(inboundSvc *InboundService, email string, inboundIds []int) (bool, error) {
	if email == "" {
		return false, common.NewError("client email is required")
	}
	rec, err := s.GetRecordByEmail(nil, email)
	if err != nil {
		return false, err
	}
	return s.Attach(inboundSvc, rec.Id, inboundIds)
}

func (s *ClientService) DetachByEmailMany(inboundSvc *InboundService, email string, inboundIds []int) (bool, error) {
	if email == "" {
		return false, common.NewError("client email is required")
	}
	rec, err := s.GetRecordByEmail(nil, email)
	if err != nil {
		return false, err
	}
	return s.Detach(inboundSvc, rec.Id, inboundIds)
}

func (s *ClientService) DeleteByEmail(inboundSvc *InboundService, email string, keepTraffic bool) (bool, error) {
	if email == "" {
		return false, common.NewError("client email is required")
	}
	rec, err := s.GetRecordByEmail(nil, email)
	if err == nil {
		return s.Delete(inboundSvc, rec.Id, keepTraffic)
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return false, err
	}
	inboundIds, idsErr := s.findInboundIdsByClientEmail(email)
	if idsErr != nil {
		return false, idsErr
	}
	if len(inboundIds) == 0 {
		return false, common.NewError(fmt.Sprintf("client %q not found in any inbound or client record", email))
	}
	needRestart := false
	for _, ibId := range inboundIds {
		nr, delErr := s.DelInboundClientByEmail(inboundSvc, ibId, email, false)
		if delErr != nil {
			if errors.Is(delErr, ErrClientNotInInbound) {
				continue
			}
			return needRestart, delErr
		}
		if nr {
			needRestart = true
		}
	}
	if !keepTraffic {
		db := database.GetDB()
		if err := db.Where("email = ?", email).Delete(&xray.ClientTraffic{}).Error; err != nil {
			return needRestart, err
		}
		if err := clearGlobalTraffic(db, email); err != nil {
			return needRestart, err
		}
		if err := db.Where("client_email = ?", email).Delete(&model.InboundClientIps{}).Error; err != nil {
			return needRestart, err
		}
	}
	return needRestart, nil
}

func (s *ClientService) UpdateByEmail(inboundSvc *InboundService, email string, updated model.Client, inboundFilter ...int) (bool, error) {
	if email == "" {
		return false, common.NewError("client email is required")
	}
	rec, err := s.GetRecordByEmail(nil, email)
	if err != nil {
		return false, err
	}
	return s.Update(inboundSvc, rec.Id, updated, inboundFilter...)
}

func (s *ClientService) Detach(inboundSvc *InboundService, id int, inboundIds []int) (bool, error) {
	existing, err := s.GetByID(id)
	if err != nil {
		return false, err
	}
	currentIds, err := s.GetInboundIdsForRecord(id)
	if err != nil {
		return false, err
	}
	have := make(map[int]struct{}, len(currentIds))
	for _, x := range currentIds {
		have[x] = struct{}{}
	}

	needRestart := false
	for _, ibId := range inboundIds {
		if _, attached := have[ibId]; !attached {
			continue
		}
		if _, getErr := inboundSvc.GetInbound(ibId); getErr != nil {
			return needRestart, getErr
		}
		// Detach by email — the client's stable identity (see Delete).
		if existing.Email == "" {
			continue
		}
		nr, delErr := s.DelInboundClientByEmail(inboundSvc, ibId, existing.Email, true)
		if delErr != nil {
			if errors.Is(delErr, ErrClientNotInInbound) {
				continue
			}
			return needRestart, delErr
		}
		if nr {
			needRestart = true
		}
	}
	return needRestart, nil
}
