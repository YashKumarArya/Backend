export declare function initKafka(): Promise<void>;
export declare function produce(topic: string, message: any): Promise<boolean>;
export declare function _getProduced(): {
    topic: string;
    message: any;
}[];
