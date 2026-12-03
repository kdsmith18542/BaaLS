/**
 * BaaLS Node.js SDK
 *
 * Wraps the C FFI bindings (src/ffi.rs) via ffi-napi.
 * Requires the compiled cdylib at ../../target/release/libbaals.{so,dylib} or baals.dll.
 */
'use strict';

const path = require('path');

function getLibPath() {
    const platform = process.platform;
    const base = path.join(__dirname, '..', '..', 'target', 'release');
    switch (platform) {
        case 'linux':
            return path.join(base, 'libbaals.so');
        case 'darwin':
            return path.join(base, 'libbaals.dylib');
        case 'win32':
            return path.join(base, 'baals.dll');
        default:
            throw new Error(`Unsupported platform: ${platform}`);
    }
}

let ffi;
try {
    ffi = require('ffi-napi');
} catch (_) {
    ffi = null;
}

let lib = null;

function getLib() {
    if (lib) return lib;
    const libPath = process.env.BAALS_LIB_PATH || getLibPath();
    if (!ffi) {
        throw new Error(
            'ffi-napi is required. Install with: npm install ffi-napi'
        );
    }
    lib = ffi.Library(libPath, {
        // NOTE: signatures mirror src/ffi.rs exactly (19 exported fns).
        // baals_sdk_init takes (data_dir, backend); backend is "sled" or "redb".
        baals_sdk_init: ['uint32', ['string', 'string']],
        baals_sdk_start: ['uint32', []],
        baals_sdk_stop: ['uint32', []],
        baals_sdk_chain_state_json: ['string', []],
        baals_sdk_get_block_by_height: ['string', ['uint64']],
        baals_sdk_get_transaction: ['string', ['pointer']],
        baals_sdk_get_account: ['string', ['pointer']],
        baals_sdk_submit_tx: ['uint32', ['string']],
        baals_sdk_create_account: ['uint32', ['pointer', 'uint64']],
        baals_sdk_deploy_contract: ['string', ['pointer', 'pointer', 'uint32', 'pointer', 'uint32', 'uint64']],
        baals_sdk_call_contract: ['string', ['pointer', 'pointer', 'string', 'pointer', 'uint32', 'uint64']],
        baals_sdk_query_contract: ['string', ['pointer', 'string', 'pointer', 'uint32']],
        baals_sdk_add_peer: ['uint32', ['string']],
        baals_sdk_remove_peer: ['uint32', ['string']],
        baals_sdk_trigger_sync: ['uint32', []],
        baals_sdk_known_peers_json: ['string', []],
        baals_sdk_shutdown: ['uint32', []],
        baals_sdk_version: ['string', []],
        // Rust frees with CString::from_raw on *mut c_char, so this is a raw pointer.
        // Ownership note: ffi-napi copies 'string' returns into JS strings, so the
        // Rust-side allocation is intentionally NOT freed here. To reclaim it, declare
        // the JSON-returning fns above as 'pointer', read via ref-napi's readCString,
        // then pass the original pointer to free_string.
        baals_sdk_free_string: ['void', ['pointer']],
    });
    return lib;
}

function hexToBuffer(hex) {
    if (typeof hex === 'string') {
        return Buffer.from(hex, 'hex');
    }
    return hex;
}

class BaalsClient {
    constructor() {
        this._lib = getLib();
        this._started = false;
    }

    /** Initialize a BaaLS node with the given data directory. */
    static async new(dataDir, backend) {
        const client = new BaalsClient();
        if (!dataDir) {
            dataDir = path.join(process.env.HOME || process.env.USERPROFILE || '.', '.baals', 'data');
        }
        // Rust: baals_sdk_init(data_dir: *const c_char, backend: *const c_char).
        const code = client._lib.baals_sdk_init(dataDir, backend || process.env.BAALS_STORAGE_BACKEND || 'sled');
        if (code !== 0) {
            throw new Error(`baals_sdk_init failed with code ${code}`);
        }
        return client;
    }

    /** Start block production. */
    async start() {
        const code = this._lib.baals_sdk_start();
        if (code !== 0) {
            throw new Error(`baals_sdk_start failed with code ${code}`);
        }
        this._started = true;
    }

    /** Stop the node. */
    async stop() {
        const code = this._lib.baals_sdk_stop();
        if (code !== 0) {
            throw new Error(`baals_sdk_stop failed with code ${code}`);
        }
        this._started = false;
    }

    /** Get current chain state. */
    async chainState() {
        const json = this._lib.baals_sdk_chain_state_json();
        return JSON.parse(json);
    }

    /** Get a block by height. */
    async getBlockByHeight(height) {
        const json = this._lib.baals_sdk_get_block_by_height(height);
        if (!json) return null;
        return JSON.parse(json);
    }

    /** Get a transaction by hex hash. */
    async getTransaction(hashHex) {
        const buf = hexToBuffer(hashHex);
        const json = this._lib.baals_sdk_get_transaction(buf);
        if (!json) return null;
        return JSON.parse(json);
    }

    /** Get an account by hex public key. */
    async getAccount(pubkeyHex) {
        const buf = hexToBuffer(pubkeyHex);
        const json = this._lib.baals_sdk_get_account(buf);
        if (!json) return null;
        return JSON.parse(json);
    }

    /** Submit a transaction as a JSON string. */
    async submitTx(txJSON) {
        if (typeof txJSON !== 'string') {
            txJSON = JSON.stringify(txJSON);
        }
        const code = this._lib.baals_sdk_submit_tx(txJSON);
        if (code !== 0) {
            throw new Error(`baals_sdk_submit_tx failed with code ${code}`);
        }
    }

    /** Create a wallet account. */
    async createAccount(pubkeyHex, balance) {
        const buf = hexToBuffer(pubkeyHex);
        const code = this._lib.baals_sdk_create_account(buf, balance);
        if (code !== 0) {
            throw new Error(`baals_sdk_create_account failed with code ${code}`);
        }
    }

    /** Deploy a WASM contract. Returns contract ID hex. */
    async deployContract(deployerHex, wasm, initPayload, gasLimit) {
        const deployerBuf = hexToBuffer(deployerHex);
        const wasmBuf = Buffer.from(wasm);
        const initBuf = initPayload ? Buffer.from(initPayload) : Buffer.alloc(0);
        const gas = gasLimit || 1000000;
        const json = this._lib.baals_sdk_deploy_contract(
            deployerBuf,
            wasmBuf,
            wasmBuf.length,
            initBuf,
            initBuf.length,
            gas
        );
        const result = JSON.parse(json);
        return result.contract_id;
    }

    /** Call a contract method. */
    async callContract(callerHex, contractIdHex, method, args, value) {
        const callerBuf = hexToBuffer(callerHex);
        const contractBuf = hexToBuffer(contractIdHex);
        const argsBuf = args ? Buffer.from(args) : Buffer.alloc(0);
        const val = value || 0;
        const json = this._lib.baals_sdk_call_contract(
            callerBuf,
            contractBuf,
            method,
            argsBuf,
            argsBuf.length,
            val
        );
        return JSON.parse(json);
    }

    /** Read-only contract query. */
    async queryContract(contractIdHex, method, payload) {
        const contractBuf = hexToBuffer(contractIdHex);
        const payloadBuf = payload ? Buffer.from(payload) : Buffer.alloc(0);
        const json = this._lib.baals_sdk_query_contract(
            contractBuf,
            method,
            payloadBuf,
            payloadBuf.length
        );
        return JSON.parse(json);
    }

    /** Add a P2P peer by multiaddr/host string. */
    async addPeer(address) {
        const code = this._lib.baals_sdk_add_peer(address);
        if (code !== 0) {
            throw new Error(`baals_sdk_add_peer failed with code ${code}`);
        }
    }

    /** Remove a P2P peer. */
    async removePeer(address) {
        const code = this._lib.baals_sdk_remove_peer(address);
        if (code !== 0) {
            throw new Error(`baals_sdk_remove_peer failed with code ${code}`);
        }
    }

    /** Trigger a sync round. */
    async triggerSync() {
        const code = this._lib.baals_sdk_trigger_sync();
        if (code !== 0) {
            throw new Error(`baals_sdk_trigger_sync failed with code ${code}`);
        }
    }

    /** List known peers. */
    async knownPeers() {
        const json = this._lib.baals_sdk_known_peers_json();
        if (!json) return [];
        return JSON.parse(json);
    }

    /** Shut the SDK node down. */
    async shutdown() {
        const code = this._lib.baals_sdk_shutdown();
        if (code !== 0) {
            throw new Error(`baals_sdk_shutdown failed with code ${code}`);
        }
        this._started = false;
    }

    /** Node version string. */
    async version() {
        return this._lib.baals_sdk_version();
    }
}

module.exports = { BaalsClient };
