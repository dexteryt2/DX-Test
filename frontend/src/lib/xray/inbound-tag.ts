// Client-side mirror of the backend inbound-tag derivation
// (web/service/port_conflict.go). Keep in sync; inbound-tag.test.ts guards parity.

type TransportBits = number;
const TCP: TransportBits = 1;
const UDP: TransportBits = 2;

function asString(v: unknown): string {
  return typeof v === 'string' ? v : '';
}

function inboundTransports(
  protocol: string,
  streamSettings: Record<string, unknown> | undefined,
  settings: Record<string, unknown> | undefined,
): TransportBits {
  if (protocol === 'hysteria' || protocol === 'wireguard') return UDP;

  let bits: TransportBits = 0;
  const network = asString(streamSettings?.network);
  if (network === 'kcp' || network === 'quic') bits |= UDP;
  else bits |= TCP;

  if (settings) {
    if (protocol === 'shadowsocks' || protocol === 'tunnel') {
      const key = protocol === 'tunnel' ? 'allowedNetwork' : 'network';
      const n = asString(settings[key]);
      if (n !== '') {
        bits = 0;
        for (const part of n.split(',')) {
          const p = part.trim();
          if (p === 'tcp') bits |= TCP;
          else if (p === 'udp') bits |= UDP;
        }
      }
    } else if (protocol === 'mixed') {
      if (settings.udp === true) bits |= UDP;
    }
  }

  if (bits === 0) bits = TCP;
  return bits;
}

function transportTagSuffix(bits: TransportBits): string {
  if (bits === TCP) return 'tcp';
  if (bits === UDP) return 'udp';
  if (bits === (TCP | UDP)) return 'tcpudp';
  return 'any';
}

function baseInboundTag(port: number, identifier: string): string {
  let base = `in-${port}`;
  if (identifier) base += `-${identifier}`;
  return base;
}

function nodeTagPrefix(nodeId: number | null | undefined): string {
  return nodeId == null ? '' : `n${nodeId}-`;
}

// sanitizeIdentifier mirrors the backend's sanitizeIdentifier in
// port_conflict.go: lowercases, replaces non-alnum with '-', collapses
// consecutive '-', trims leading/trailing '-', caps at 20 chars.
function sanitizeIdentifier(s: string): string {
  let result = s.toLowerCase().replace(/[^a-z0-9]+/g, '-');
  result = result.replace(/^-+|-+$/g, '');
  if (result.length > 20) result = result.slice(0, 20);
  return result;
}

// inboundRoutingIdentifier mirrors the backend's inboundRoutingIdentifier
// in port_conflict.go.  Extracts the routing identifier used for
// shared-port disambiguation: SNI for tls/reality, Path for none-security
// http-based transports (xhttp, ws, httpupgrade).
function inboundRoutingIdentifier(streamSettings: Record<string, unknown> | undefined): { kind: string; value: string } {
  if (!streamSettings) return { kind: '', value: '' };
  const security = asString(streamSettings.security);
  switch (security) {
    case 'tls': {
      const tls = streamSettings.tlsSettings as Record<string, unknown> | undefined;
      const serverName = asString(tls?.serverName);
      if (serverName) return { kind: 'SNI', value: serverName };
      break;
    }
    case 'reality': {
      const reality = streamSettings.realitySettings as Record<string, unknown> | undefined;
      const serverNames = reality?.serverNames;
      if (Array.isArray(serverNames) && serverNames.length > 0 && typeof serverNames[0] === 'string' && serverNames[0] !== '') {
        return { kind: 'SNI', value: serverNames[0] as string };
      }
      break;
    }
    case 'none': {
      const network = asString(streamSettings.network);
      let settingsKey = '';
      if (network === 'xhttp') settingsKey = 'xhttpSettings';
      else if (network === 'ws') settingsKey = 'wsSettings';
      else if (network === 'httpupgrade') settingsKey = 'httpupgradeSettings';
      if (!settingsKey) break;
      const netSettings = streamSettings[settingsKey] as Record<string, unknown> | undefined;
      const path = asString(netSettings?.path);
      if (path) return { kind: 'Path', value: path };
      break;
    }
  }
  return { kind: '', value: '' };
}

export interface InboundTagInput {
  port: number;
  nodeId: number | null | undefined;
  protocol: string;
  streamSettings?: Record<string, unknown>;
  settings?: Record<string, unknown>;
  sharedPort?: boolean;
}

export function composeInboundTag(input: InboundTagInput): string {
  const bits = inboundTransports(input.protocol, input.streamSettings, input.settings);
  let identifier = '';
  if (input.sharedPort) {
    const { value } = inboundRoutingIdentifier(input.streamSettings);
    if (value) identifier = sanitizeIdentifier(value);
  }
  return (
    nodeTagPrefix(input.nodeId)
    + baseInboundTag(input.port ?? 0, identifier)
    + '-'
    + transportTagSuffix(bits)
  );
}

export function isAutoInboundTag(tag: string, input: InboundTagInput): boolean {
  if (tag === '') return true;
  const base = composeInboundTag(input);
  if (tag === base) return true;
  const prefix = `${base}-`;
  if (!tag.startsWith(prefix)) return false;
  const suffix = tag.slice(prefix.length);
  return suffix !== '' && /^[0-9]+$/.test(suffix);
}
