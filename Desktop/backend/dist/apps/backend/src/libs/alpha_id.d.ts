/**
 * Resolve or generate a canonical alpha_id for an alert
 * - Prefer explicit alpha_id / alphaId / id from the payload
 * - Otherwise use crypto.randomUUID() if available, else fall back to uuidv4()
 */
export declare function generateAlphaId(payload?: any): string;
declare const _default: {
    generateAlphaId: typeof generateAlphaId;
};
export default _default;
