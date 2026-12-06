// ECDH is mentioned here only in a comment.
export const pair = () => crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
export const header = { alg: 'RS256' };
export const sessionToken = 't_' + Math.random().toString(36);
export const kem = 'X25519MLKEM768';
