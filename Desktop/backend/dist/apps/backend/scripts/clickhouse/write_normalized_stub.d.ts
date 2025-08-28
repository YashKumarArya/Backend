declare const CLICKHOUSE_URL: string;
declare function getFetch(): Promise<any>;
declare function writeNormalized(row: any): Promise<boolean>;
declare function main(): Promise<void>;
