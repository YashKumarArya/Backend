"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.initKafka = initKafka;
exports.produce = produce;
exports._getProduced = _getProduced;
// Kafka producer/consumer setup (stub)
const config_1 = require("../config");
let started = false;
const produced = [];
async function initKafka() {
    // initialise Kafka producer/consumer (dev stub)
    started = true;
    console.log('Kafka initialized with brokers', config_1.config.kafka.brokers);
}
async function produce(topic, message) {
    if (!started) {
        throw new Error('Kafka not initialized');
    }
    const payload = { topic, message, timestamp: Date.now() };
    produced.push(payload);
    console.log('Produced to Kafka (stub):', topic, message);
    return true;
}
function _getProduced() {
    return produced;
}
//# sourceMappingURL=kafka.js.map