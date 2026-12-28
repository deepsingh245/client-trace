// Type definitions for client-trace/server.js.
// Hand-written: update this file whenever server.js changes.

/**
 * Stores a nonce until `expiresAt` (ms since the epoch) and returns `true` only if it was new.
 * The check and the write must be atomic, for example Redis `SET key 1 NX PXAT expiresAt`.
 */
export type ConsumeNonce = (nonce: string, expiresAt: number) => boolean | Promise<boolean>;

export type RequestProofFailure =
  | 'malformed'
  | 'wrong-key'
  | 'bad-signature'
  | 'method-mismatch'
  | 'url-mismatch'
  | 'body-mismatch'
  | 'expired'
  | 'issued-in-future'
  | 'replayed';

export type RequestProofResult =
  | { valid: true; thumbprint: string; reason?: undefined }
  | { valid: false; thumbprint?: undefined; reason: RequestProofFailure };

export interface VerifyRequestProofOptions {
  proof: string;
  method: string;
  /** Full public URL of the request, as the browser sees it. */
  url: string;
  /** Raw request body, before parsing. */
  body?: string | ArrayBuffer | ArrayBufferView;
  /** Thumbprint saved at sign-in. Use `null` only while registering a key. */
  expectedThumbprint: string | null;
  /** Defaults to 60. */
  maxAgeSeconds?: number;
  /** Use `false` to skip replay protection. */
  consumeNonce: ConsumeNonce | false;
}

/** Verifies a proof made by `createRequestSigner().sign()`. */
export function verifyRequestProof(options: VerifyRequestProofOptions): Promise<RequestProofResult>;

export type SignedPayloadFailure =
  | 'malformed'
  | 'bad-signature'
  | 'expired'
  | 'issued-in-future'
  | 'missing-nonce'
  | 'replayed';

export type SignedPayloadResult =
  | { valid: true; reason?: undefined }
  | { valid: false; reason: SignedPayloadFailure };

/** Verifies the output of `signPayload()`. With `consumeNonce`, `payload.nonce` is required. */
export function verifySignedPayload(
  signed: { payload: unknown; timestamp: number; signature: string },
  secret: string,
  options: {
    /** Defaults to 300. */
    maxAgeSeconds?: number;
    /** Use `false` to skip replay protection. */
    consumeNonce: ConsumeNonce | false;
  }
): Promise<SignedPayloadResult>;
