package model

// MtprotoClientTraffic holds per-inbound, per-label traffic accounting for
// MTProto (Telegram Proxy) secrets. Unlike xray.ClientTraffic which is
// email-keyed (one shared row across all inbounds), this table is keyed by
// (InboundId, Email) so config-protocol traffic and proxy traffic never
// collide even when a client is attached to both a VLESS inbound and an
// MTProto inbound with the same email.
type MtprotoClientTraffic struct {
	Id        int   `json:"id" gorm:"primaryKey;autoIncrement"`
	InboundId int   `json:"inboundId" gorm:"uniqueIndex:idx_mtc_inbound_email,priority:1;not null"`
	Email     string `json:"email" gorm:"uniqueIndex:idx_mtc_inbound_email,priority:2;not null"`
	Up        int64  `json:"up"`
	Down      int64  `json:"down"`
	Total     int64  `json:"total"`
}
