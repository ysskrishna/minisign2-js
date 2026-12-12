export type Algorithm = "Ed" | "SL";
export interface PublicKey { algorithm: Algorithm; keyId: Uint8Array; keyIdHex: string; publicKey: Uint8Array; untrustedComment?: string; }
export interface Signature { algorithm: "Ed" | "ED" | "SL"; keyId: Uint8Array; keyIdHex: string; signature: Uint8Array; untrustedComment: string; trustedComment: string; globalSignature?: Uint8Array; }
export interface SecretKey { algorithm: Algorithm; keyId: Uint8Array; keyIdHex: string; secretKey: Uint8Array; publicKey: Uint8Array; encrypted: boolean; }
export interface VerifyResult { trustedComment: string; algorithm: Signature["algorithm"]; keyIdHex: string; }
export declare class MinisignError extends Error {}
export declare const SLH_SIGNATURE_SIZE: 7856;
export declare function parsePublicKey(text: string): PublicKey;
export declare function parseSignature(text: string): Signature;
export declare function parseSecretKey(text: string, opts?: { password?: string }): SecretKey;
export declare function verify(message: string | Uint8Array, signature: string | Signature, publicKey: string | PublicKey, opts?: { allowLegacy?: boolean }): VerifyResult;
export declare function isValid(message: string | Uint8Array, signature: string | Signature, publicKey: string | PublicKey, opts?: { allowLegacy?: boolean }): boolean;
export declare function sign(message: string | Uint8Array, secretKey: string | SecretKey, opts?: { password?: string; trustedComment?: string; untrustedComment?: string }): string;
export declare function publicKeyFromSecretKey(sk: SecretKey): string;
export declare function generateKeyPair(algorithm?: Algorithm): { secretKey: SecretKey; secretKeyText: string; publicKeyText: string };
export declare function scryptParams(opslimit: bigint, memlimit: bigint): { N: number; r: number; p: number };
