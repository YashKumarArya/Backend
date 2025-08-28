export declare const config: {
    port: number;
    kafka: {
        brokers: string[];
        clientId: string;
    };
    clickhouseUrl: string;
    clickhouseUser: string;
    clickhousePassword: string;
};
export type Config = typeof config;
