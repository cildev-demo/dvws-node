/** @param {string} value */
function toBase15(value) {
  return Array.from(value, (character) => character.charCodeAt(0).toString(15)).join('');
}

const pattern = /[a-zA-Z0-9_\-+\.]/;

function randomByte() {
  const crypto = globalThis.crypto;
  if (!crypto?.getRandomValues) {
    throw new Error('Secure random generator unavailable');
  }
  return crypto.getRandomValues(new Uint8Array(1))[0];
}

export const PassGen = {
  /** @param {number} length */
  generate(length) {
    return Array.from({ length }, () => {
      while (true) {
        const character = String.fromCharCode(randomByte());
        if (pattern.test(character)) return toBase15(character);
      }
    }).join('');
  }
};
