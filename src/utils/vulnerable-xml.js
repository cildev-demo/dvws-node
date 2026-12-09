const { DOMParser } = require('@xmldom/xmldom');

const MAX_XML_LENGTH = 1024 * 1024;
const MAX_ENTITY_COUNT = 10000;
const MAX_ENTITY_DEPTH = 20;
const MAX_EXPANDED_LENGTH = 1024 * 1024;

function parseVulnerableXml(xml) {
  if (typeof xml !== 'string') throw new Error('Invalid XML input');
  if (xml.length > MAX_XML_LENGTH) throw new Error('XML input too large');

  const declarations = new Map();
  const doctypeStart = xml.search(/<!DOCTYPE\b/i);
  let documentXml = xml;

  if (doctypeStart !== -1) {
    let quote = null;
    let subsetDepth = 0;
    let doctypeEnd = -1;

    for (let index = doctypeStart + 9; index < xml.length; index++) {
      const character = xml[index];
      if (quote) {
        if (character === quote) quote = null;
      } else if (character === '\x22' || character === '\x27') {
        quote = character;
      } else if (character === '[') {
        subsetDepth++;
      } else if (character === ']') {
        subsetDepth--;
      } else if (character === '>' && subsetDepth === 0) {
        doctypeEnd = index + 1;
        break;
      }
    }

    if (doctypeEnd === -1) throw new Error('Invalid XML DOCTYPE');

    const doctype = xml.slice(doctypeStart, doctypeEnd);
    if (/<!DOCTYPE\b[^\[>]*(?:SYSTEM|PUBLIC)\b/i.test(doctype)) {
      throw new Error('External XML DTDs are not allowed');
    }
    if (/<!ENTITY\s+%/i.test(doctype)) {
      throw new Error('XML parameter entities are not allowed');
    }

    const entityDeclaration = /<!ENTITY\s+([A-Za-z_][\w.:-]*)\s+(?:(SYSTEM|PUBLIC)\s+)?([\x22'])([\s\S]*?)\3\s*>/g;
    let match;
    while ((match = entityDeclaration.exec(doctype)) !== null) {
      if (match[2]) throw new Error('External XML entities are not allowed');
      declarations.set(match[1], match[4]);
    }

    documentXml = xml.slice(0, doctypeStart) + xml.slice(doctypeEnd);
  }

  let expansions = 0;

  function expand(value, resolving = new Set()) {
    if (resolving.size > MAX_ENTITY_DEPTH) throw new Error('XML entity nesting too deep');
    return value.replace(/&([A-Za-z_][\w.:-]*);/g, (reference, name) => {
      const declaration = declarations.get(name);
      if (declaration === undefined) return reference;
      if (resolving.has(name)) throw new Error('Recursive XML entity: ' + name);
      expansions++;
      if (expansions > MAX_ENTITY_COUNT) throw new Error('Too many XML entity expansions');
      resolving.add(name);
      try {
        const expanded = expand(declaration, resolving);
        if (expanded.length > MAX_EXPANDED_LENGTH) throw new Error('XML entity expansion too large');
        return expanded;
      } finally {
        resolving.delete(name);
      }
    });
  }

  const expandedXml = expand(documentXml);
  if (expandedXml.length > MAX_EXPANDED_LENGTH) throw new Error('Expanded XML too large');

  const document = new DOMParser({
    noent: false,
    nonet: true,
    onError: (level, message) => {
      if (level === 'warning') return;
      throw new Error(message);
    }
  }).parseFromString(expandedXml, 'application/xml');

  if (!document.documentElement) throw new Error('XML root element missing');
  return document;
}

module.exports = { parseVulnerableXml };
