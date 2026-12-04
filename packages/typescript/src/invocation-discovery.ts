import {performance} from 'node:perf_hooks';
import {native} from './native.js';
import {encodeJson, utf8, type JsonObject} from './json.js';
import {CapabilityDirectory, DiscoveryError} from './discovery.js';

/** Own one private parent-bound metadata exchange, without bearer substitution. */
export async function queryInvocation(startup: string, context: JsonObject, parent: string,
    sequence: bigint, expiry: number | null, signal: AbortSignal,
    check: () => void): Promise<CapabilityDirectory> {
  if (typeof native.discoveryRequest !== 'function' || typeof native.openDiscoveryExchange !== 'function') {
    throw new DiscoveryError('unsupported');
  }
  const packet = native.discoveryRequest(startup, utf8(encodeJson(context)), parent, String(sequence));
  const request = utf8(native.decodeDiscoveryFrame(packet).metadata);
  const duration = Math.max(0, Math.min(30_000, expiry === null ? 30_000 : expiry - performance.now()));
  const timer = AbortSignal.timeout(Math.ceil(duration));
  const combined = AbortSignal.any([signal, timer]);
  check();
  const exchangeId = native.openDiscoveryExchange();
  const abort = (): void => native.closeDiscoveryExchange(exchangeId);
  combined.addEventListener('abort', abort, {once: true});
  if (combined.aborted) native.closeDiscoveryExchange(exchangeId);
  try {
    const bytes = await native.executeDiscoveryExchange(exchangeId, startup, packet, duration / 1000);
    check();
    let response: ReturnType<typeof native.discoveryResponse>;
    try { response = native.discoveryResponse(startup, request, bytes); }
    catch { throw new DiscoveryError('invalid_directory'); }
    if (response.error != null) {
      if (response.error !== 'denied' && response.error !== 'unavailable' && response.error !== 'limit') {
        throw new DiscoveryError('invalid_directory');
      }
      throw new DiscoveryError(response.error);
    }
    const result = CapabilityDirectory.fromJson(response.payload);
    check(); return result;
  } catch (error) {
    if (error instanceof DiscoveryError) throw error;
    const message = error instanceof Error ? error.message : '';
    if (message.includes('ELIMIT')) throw new DiscoveryError('limit');
    if (message.includes('EPROTO')) throw new DiscoveryError('invalid_directory');
    if (message.includes('ETIMEDOUT') || timer.aborted) throw new DiscoveryError('timeout');
    if (message.includes('ECANCELLED') || signal.aborted) throw new DiscoveryError('cancelled');
    if (message.includes('ENOENT')) throw new DiscoveryError('unsupported');
    throw new DiscoveryError('unavailable');
  } finally {
    combined.removeEventListener('abort', abort);
    native.closeDiscoveryExchange(exchangeId);
  }
}
