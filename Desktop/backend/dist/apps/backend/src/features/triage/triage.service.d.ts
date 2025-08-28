export declare const triageService: {
    score: (id: string, fallbackSeverity?: string) => Promise<any>;
};
export declare function computeS0ByEmbeddings(id: string, fallbackSeverity?: string): Promise<any>;
export declare function decideRouting(s0: number): {
    route: string;
    s1: number;
};
