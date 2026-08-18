import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Button,
  Form,
  Input,
  Modal,
  Space,
  message,
} from 'antd';

import { HttpUtil } from '@/utils';
import type { DBInbound } from '@/models/dbinbound';

interface TelegramProxyFormModalProps {
  open: boolean;
  onClose: () => void;
  onSaved: () => void;
  existingInbound?: DBInbound | null;
  existingInbounds?: DBInbound[];
  railwayTcpProxyDomain?: string;
  railwayTcpProxyPort?: string;
  railwayApplicationPort?: string;
}

/** Compute the next free remark by appending " 2", " 3", etc. */
function suggestUniqueRemark(base: string, existingRemarks: string[]): string {
  const taken = new Set(existingRemarks.map((r) => r.toLowerCase()));
  if (!taken.has(base.toLowerCase())) return base;
  for (let i = 2; i < 100; i++) {
    const candidate = `${base} ${i}`;
    if (!taken.has(candidate.toLowerCase())) return candidate;
  }
  return `${base} ${existingRemarks.length + 1}`;
}

/** Parse the inbound's settings JSON and return the raw object. */
function parseSettings(settings: unknown): Record<string, unknown> {
  if (!settings) return {};
  try {
    const s = typeof settings === 'string' ? settings : JSON.stringify(settings);
    return JSON.parse(s);
  } catch {
    return {};
  }
}

export default function TelegramProxyFormModal({
  open,
  onClose,
  onSaved,
  existingInbound,
  existingInbounds,
  railwayTcpProxyDomain,
  railwayTcpProxyPort,
  railwayApplicationPort,
}: TelegramProxyFormModalProps) {
  const { t } = useTranslation();
  const [messageApi, messageContextHolder] = message.useMessage();
  const [submitting, setSubmitting] = useState(false);

  const isEdit = !!existingInbound;

  const [domain, setDomain] = useState('www.cloudflare.com');
  const [remark, setRemark] = useState('');
  const [remarkManuallyEdited, setRemarkManuallyEdited] = useState(false);

  const defaultRemark = t('pages.inbounds.telegramProxy');

  // Reset state when the modal opens in create mode.
  useEffect(() => {
    if (open && !isEdit) {
      setDomain('www.cloudflare.com');
      setRemarkManuallyEdited(false);
    }
  }, [open, isEdit]);

  // Auto-suggest a domain-based remark when the domain changes, unless the
  // user has manually typed a custom remark.
  useEffect(() => {
    if (!open || isEdit || remarkManuallyEdited) return;
    const base = `In-Telegram-(${domain.trim() || 'www.cloudflare.com'})`;
    const mtprotoRemarks = (existingInbounds || [])
      .filter((ib) => ib.protocol === 'mtproto')
      .map((ib) => ib.remark || '');
    setRemark(suggestUniqueRemark(base, mtprotoRemarks));
  }, [open, isEdit, remarkManuallyEdited, domain, existingInbounds]);

  const canSubmit = domain.trim().length > 0 && remark.trim().length > 0 && !submitting;

  const handleSubmit = useCallback(async () => {
    if (!canSubmit) return;
    setSubmitting(true);
    try {
      // Validate remark is not a duplicate of an existing MTProto inbound.
      const trimmedRemark = remark.trim();
      if (!trimmedRemark) {
        messageApi.error(t('pages.inbounds.remarkRequired'));
        setSubmitting(false);
        return;
      }
      const duplicate = (existingInbounds || []).find(
        (ib) => ib.protocol === 'mtproto' && ib.id !== existingInbound?.id
          && (ib.remark || '').toLowerCase() === trimmedRemark.toLowerCase(),
      );
      if (duplicate) {
        messageApi.error(t('pages.inbounds.telegramProxyDuplicateRemark', { remark: trimmedRemark }));
        setSubmitting(false);
        return;
      }

      const settings: Record<string, unknown> = {
        fakeTlsDomain: domain.trim(),
      };

      // Compute the external-facing domain and port for share links.
      const extDomain = railwayTcpProxyDomain
        || (typeof window !== 'undefined' ? window.location.hostname : '');
      const extPort = (railwayTcpProxyPort && parseInt(railwayTcpProxyPort, 10)) || 0;

      // For create: always set externalPort so genMtprotoLink uses the
      // correct Railway TCP proxy port.
      // For edit: preserve existing externalPort unless the user is setting
      // a new Railway domain for the first time.
      if (!isEdit || !existingInbound) {
        if (extPort > 0) {
          settings.externalPort = extPort;
        }
      } else {
        const current = parseSettings(existingInbound.settings);
        // Preserve secrets, secretMeta, externalPort, etc.
        if (current.secrets) settings.secrets = current.secrets;
        if (current.secretMeta) settings.secretMeta = current.secretMeta;
        if (current.secret) settings.secret = current.secret;
        // Preserve externalPort if already set; otherwise set from Railway env.
        if (current.externalPort) {
          settings.externalPort = current.externalPort;
        } else if (extPort > 0) {
          settings.externalPort = extPort;
        }
      }

      if (isEdit && existingInbound) {
        // EDIT: preserve existing shareAddr/shareAddrStrategy.
        const existingStrategy = existingInbound.shareAddrStrategy || 'node';
        const existingShareAddr = existingInbound.shareAddr || '';
        // Only set shareAddrStrategy to 'custom' if Railway domain is
        // available and the inbound doesn't already have a custom address.
        let shareAddrStrategy = existingStrategy;
        let shareAddr = existingShareAddr;
        if (extDomain && existingStrategy !== 'custom' && !existingShareAddr) {
          shareAddrStrategy = 'custom';
          shareAddr = extDomain;
        }

        const payload = {
          id: existingInbound.id,
          port: existingInbound.port,
          protocol: 'mtproto',
          // Send empty tag so resolveInboundTag regenerates it from the
          // CURRENT fakeTlsDomain, matching the create-mode behavior.
          tag: '',
          enable: existingInbound.enable,
          remark: remark || t('pages.inbounds.telegramProxy'),
          listen: existingInbound.listen || '0.0.0.0',
          up: existingInbound.up || 0,
          down: existingInbound.down || 0,
          total: existingInbound.total || 0,
          settings: JSON.stringify(settings),
          streamSettings: '',
          sniffing: '',
          sharedPort: existingInbound.sharedPort ?? true,
          shareAddrStrategy,
          shareAddr,
          expiryTime: existingInbound.expiryTime || 0,
          trafficReset: existingInbound.trafficReset || 'never',
          lastTrafficResetTime: existingInbound.lastTrafficResetTime || 0,
        };

        const msg = await HttpUtil.post(`/panel/api/inbounds/update/${existingInbound.id}`, payload);
        if (msg?.success) {
          messageApi.success(t('save'));
          onSaved();
          onClose();
        }
      } else {
        // CREATE: auto-populate port and share address from Railway env vars.
        const appPort = (railwayApplicationPort && parseInt(railwayApplicationPort, 10)) || 0;
        const payload: Record<string, unknown> = {
          port: appPort,
          protocol: 'mtproto',
          tag: '',
          enable: true,
          remark: remark || t('pages.inbounds.telegramProxy'),
          listen: '0.0.0.0',
          up: 0,
          down: 0,
          total: 0,
          settings: JSON.stringify(settings),
          streamSettings: '',
          sniffing: '',
          sharedPort: true,
          expiryTime: 0,
          trafficReset: 'never',
          lastTrafficResetTime: 0,
        };
        // Set shareAddrStrategy to 'custom' with Railway's public domain so
        // resolveInboundAddress returns the correct external address.
        if (extDomain) {
          payload.shareAddrStrategy = 'custom';
          payload.shareAddr = extDomain;
        }

        const msg = await HttpUtil.post('/panel/api/inbounds/add', payload);
        if (msg?.success) {
          messageApi.success(t('save'));
          onSaved();
          onClose();
        }
      }
    } finally {
      setSubmitting(false);
    }
  }, [canSubmit, domain, remark, isEdit, existingInbound, existingInbounds, railwayTcpProxyDomain, railwayTcpProxyPort, railwayApplicationPort, t, messageApi, onSaved, onClose]);

  return (
    <Modal
      open={open}
      title={
        <Space>
          <span>{isEdit ? t('pages.inbounds.modifyInbound') : t('pages.inbounds.telegramProxy')}</span>
        </Space>
      }
      onCancel={onClose}
      width={480}
      destroyOnClose
      footer={
        <Space>
          <Button onClick={onClose}>{t('cancel')}</Button>
          <Button type="primary" disabled={!canSubmit} loading={submitting} onClick={handleSubmit}>
            {t('save')}
          </Button>
        </Space>
      }
    >
      {messageContextHolder}
      <p style={{ marginBottom: 16, color: '#888' }}>
        {t('pages.inbounds.telegramProxyDesc')}
      </p>

      <Form layout="vertical">
        <Form.Item label={t('pages.inbounds.remark')}>
          <Input
            value={remark}
            onChange={(e) => {
              setRemark(e.target.value);
              setRemarkManuallyEdited(true);
            }}
            placeholder={t('pages.inbounds.telegramProxy')}
          />
        </Form.Item>

        <Form.Item label={t('pages.inbounds.form.fakeTlsDomain')}>
          <Input
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="www.cloudflare.com"
          />
        </Form.Item>
      </Form>
    </Modal>
  );
}
