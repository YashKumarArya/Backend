import { Request, Response } from 'express';
import { computeS0ByEmbeddings, decideRouting } from './triage.service';
import { normalizeHybrid, flatten as flattenOCSF } from '../../common/normalizer.hybrid';
import { extractFields } from '../../common/field-extractor';
import { generateAlphaId } from '../../libs/alpha_id';
import { fromTriageToWideRow, insertTriageWide } from '../../libs/clickhouse/insert_model_scores';
import { mapFlatToSnake } from '../../libs/flatten_mapper';

export async function postTriage(req: Request, res: Response) {
  const id = req.params.id;
  const raw = req.body;
  const severity = raw?.severity || raw?.event?.severity || 'unknown';
  const s0 = await computeS0ByEmbeddings(id, severity);
  const decision = decideRouting(s0);
  res.json({ id, s0, decision });
}

export async function postTriagePreview(req: Request, res: Response) {
  try {
    const raw = req.body || {};
    const sourceType = (req.query.sourceType as string) || 'EDR';
    const alphaId = generateAlphaId(raw);

    // Build nested OCSF for triage (includes enrichments if present)
    const nested = normalizeHybrid(raw || {}, { logUnmappedFields: false }, sourceType);

    // Extract scalar fields and build snake-case map (for convenience fields)
    const extracted = extractFields(raw, nested as any, alphaId, { sourceType });
    let snake: Record<string, any> = {};
    try {
      const flat = flattenOCSF(nested as any) || {};
      snake = mapFlatToSnake(flat) || {};
    } catch { /* best-effort */ }

    const triagePayload = {
      id: String(
        (nested as any)?.threat?.id || raw?.threat_id || raw?.alert_id || raw?.id || alphaId
      ),
      alpha_id: alphaId,
      triage_file_content: nested,
      triage_file_name: (raw && (raw['file.name'] || raw?.file?.name)) ? String(raw['file.name'] || raw?.file?.name) : `${alphaId}.json`,
      triage_file_content_type: 'application/json',

      // Convenience scalar fields seen by downstream services/UI
      canonical_id: extracted.canonical_id || '',
      severity_name: extracted.severity_name || '',
      device_hostname: extracted.device_hostname || '',
      device_os_type: extracted.device_os_type || '',
      device_os_name: extracted.device_os_name || '',
      device_os_build: extracted.device_os_build || '',
      device_type: extracted.device_type || '',
      device_ipv4_addresses: extracted.device_ipv4_addresses || [],
      device_network_status: extracted.device_network_status || '',
      agent_state: extracted.agent_state || '',
      agent_is_active: extracted.agent_is_active || false,
      confidence_level: extracted.confidence_level || 0,
      classification: extracted.classification || '',
      detection_type: extracted.detection_type || '',
      analyst_verdict: extracted.analyst_verdict || '',
      originator_process: extracted.process_name || '',
      process_user: extracted.process_user || '',
      file_size: extracted.file_size || 0,
      file_extension: extracted.file_extension || '',
      file_extension_type: extracted.file_extension_type || '',
      source_ip: extracted.source_ip || '',
      dest_ip: extracted.dest_ip || '',
      incident_status: extracted.incident_status || '',
      mitigation_status: extracted.mitigation_status || '',
      email_from: extracted.email_from || '',
      email_to: extracted.email_to || '',
      url: extracted.url || '',

      // Legacy fields
      file: {
        name: snake['file_name'] ?? (nested as any)?.file?.name ?? null,
        path: snake['file_path'] ?? (nested as any)?.file?.path ?? null,
        hashes: {
          sha256: snake['sha256'] ?? (nested as any)?.file?.hashes?.sha256 ?? null,
          sha1: snake['sha1'] ?? (nested as any)?.file?.hashes?.sha1 ?? null
        }
      },
      file_name: snake['file_name'] ?? (nested as any)?.file?.name ?? null,
      sha256: snake['sha256'] ?? (nested as any)?.file?.hashes?.sha256 ?? null,
      sha1: snake['sha1'] ?? (nested as any)?.file?.hashes?.sha1 ?? null,
      file_path: snake['file_path'] ?? (nested as any)?.file?.path ?? null,
      severity_id: snake['severity_id'] ?? (nested as any)?.severity_id ?? null,
      threat_name: snake['threat_name'] ?? (nested as any)?.threat?.name ?? raw?.threat_name ?? null,
      source_vendor: snake['source_vendor'] ?? extracted.source_vendor ?? null,
      source_product: snake['source_product'] ?? extracted.source_product ?? null,
  event_time: snake['event_time'] ?? (nested as any)?.time ?? extracted.event_time ?? null,

  // Include enrichments for preview
  enrichments: Array.isArray((nested as any)?.enrichments) ? (nested as any).enrichments : []
    };

    // Optional: insert a simulated triage result into wide table if requested
    const doInsert = String(req.query.insert || '') === '1';
    let insertResult: any = null;
    if (doInsert) {
      // Accept incoming prediction fields to simulate a triage response
      const incomingScore = (req.body?.triage_results?.risk_score ?? req.body?.prediction?.risk_score);
      const incomingVerdict = (req.body?.triage_results?.predicted_verdict ?? req.body?.prediction?.predicted_verdict ?? req.body?.verdict);
      const triageSim = {
        id: triagePayload.id,
        alpha_id: triagePayload.alpha_id,
        prediction: {
          risk_score: (incomingScore !== undefined && incomingScore !== null && incomingScore !== '') ? Number(incomingScore) : undefined,
          predicted_verdict: incomingVerdict ? String(incomingVerdict).toLowerCase() : undefined
        },
        metadata: req.body?.metadata || {}
      } as any;
      try {
        const wideRow = fromTriageToWideRow(triagePayload.id, triagePayload.alpha_id, {}, triageSim);
        await insertTriageWide([wideRow]);
        insertResult = { ok: true };
      } catch (e: any) {
        insertResult = { ok: false, error: e?.message || String(e) };
      }
    }

    if (doInsert) {
      return res.json({ preview: triagePayload, insert: insertResult });
    }
    return res.json(triagePayload);
  } catch (e: any) {
    return res.status(500).json({ error: e?.message || 'triage preview failed' });
  }
}
