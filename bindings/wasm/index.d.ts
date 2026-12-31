export type PIIType = 'ADDRESS' | 'CREDIT_CARD' | 'EMAIL_ADDRESS' | 'JP_MY_NUMBER' | 'PERSON' | 'PHONE_NUMBER' | 'US_SSN';

export interface RedactOptions {
	/** Detector names to run. Empty or absent runs all of them. */
	detectors?: string[];
	/** Personal data to redact as well; `['*']` means every type. */
	pii_types?: PIIType[] | [ '*' ];
}

export interface Redaction {
	kind: 'secret' | 'pii';
	label: string;
	count: number;
}

export interface PlenoDLP {
	/** Replaces detected values with `[REDACTED:<label>]`. Throws when a scan cannot complete. */
	redact( text: string, options?: RedactOptions ): { text: string; redactions: Redaction[] };
	/** Redacts keys, strings, and numbers of a JSON-serializable value and keeps its shape. */
	redactJSON( value: unknown, options?: RedactOptions ): { value: unknown; redactions: Redaction[] };
}

/** Starts one scanner instance. Reuse it: starting takes far longer than a call. */
export function load( source: WebAssembly.Module | BufferSource ): Promise<PlenoDLP>;
