/* tslint:disable */
/* eslint-disable */

/**
 * Cascaded KDF: Argon2id(256MiB,t4,p4) → scrypt(N=2^17,r8,p1) → HMAC-SHA3-512.
 *
 * @param passphrase - user passphrase bytes
 * @param salt       - 16-byte salt
 * @param pepper     - 32-byte pepper
 *
 * @returns 32-byte derived key
 */
export function cascaded_kdf(passphrase: Uint8Array, salt: Uint8Array, pepper: Uint8Array): Uint8Array;

/**
 * Draw `n` bytes of entropy from the OS-level CSPRNG (WebCrypto via getrandom).
 */
export function entropy_draw(n: number): Uint8Array;

/**
 * One-time pad decrypt: XOR `ct` with `pad` (client supplies both).
 *
 * @param ct  - ciphertext
 * @param pad - pad (same length as ct)
 *
 * @returns recovered plaintext
 */
export function otp_decrypt(ct: Uint8Array, pad: Uint8Array): Uint8Array;

/**
 * One-time pad: XOR `msg` with a freshly-drawn `len`-byte pad.
 *
 * @param msg - message to seal
 *
 * @returns {Uint8Array} ciphertext (same length as msg)
 */
export function otp_encrypt(msg: Uint8Array): Uint8Array;

/**
 * Shamir t-of-n split over GF(2⁵⁶).
 *
 * @param secret    - bytes to split
 * @param n         - total number of shares (e.g. 5)
 * @param threshold - minimum shares to reconstruct (e.g. 3)
 *
 * @returns array of `n` Uint8Array shares
 */
export function shamir_split(secret: Uint8Array, n: number, threshold: number): Uint8Array[];

/**
 * SHA3-512 sponge: stretch `seed` to `len` bytes.
 */
export function sponge(seed: Uint8Array, len: number): Uint8Array;

/**
 * WC'86 Wegman-Carter MAC: 256-bit tag over GF(2⁸)[x]/(x³²+1).
 *
 * @param k1  - 32-byte key block 1
 * @param k2  - 32-byte key block 2
 * @param msg - message bytes
 *
 * @returns 32-byte tag
 */
export function wc_mac(k1: Uint8Array, k2: Uint8Array, msg: Uint8Array): Uint8Array;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly cascaded_kdf: (a: number, b: any, c: any, d: any) => void;
    readonly entropy_draw: (a: number, b: number) => void;
    readonly otp_decrypt: (a: number, b: any, c: any) => void;
    readonly otp_encrypt: (a: number, b: any) => void;
    readonly shamir_split: (a: number, b: any, c: number, d: number) => void;
    readonly sponge: (a: number, b: any, c: number) => void;
    readonly wc_mac: (a: number, b: any, c: any, d: any) => void;
    readonly __wbindgen_export: (a: number) => void;
    readonly __wbindgen_export2: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_add_to_stack_pointer: (a: number) => number;
    readonly __wbindgen_export3: (a: number) => void;
    readonly __wbindgen_export4: (a: number, b: number) => void;
    readonly __wbindgen_export5: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
