export declare function getFetch(): Promise<any>;
declare function tryPost(url: string, body: any, headers?: Record<string, string>, retries?: number): Promise<boolean>;
export declare function sendRawWebhook(payload: any): Promise<boolean>;
export declare function sendNormalizedWebhook(payload: any): Promise<boolean>;
export { tryPost };
declare const _default: {
    sendRawWebhook: typeof sendRawWebhook;
    sendNormalizedWebhook: typeof sendNormalizedWebhook;
};
export default _default;
