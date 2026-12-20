/**
 * Lightweight, zero-dependency XML DOMParser & XMLSerializer implementation for Node.js tests.
 * Production browser builds always use native window.DOMParser and window.XMLSerializer.
 */

function hasInvalidXmlAmpersand(str) {
  return /&(?!#\d+;|#x[0-9a-fA-F]+;|(?:amp|lt|gt|quot|apos);)/.test(str);
}

function decodeEntities(str) {
  return str.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (m, ent) => {
    if (ent === 'amp') return '&';
    if (ent === 'lt') return '<';
    if (ent === 'gt') return '>';
    if (ent === 'quot') return '"';
    if (ent === 'apos') return "'";
    if (ent.startsWith('#x') || ent.startsWith('#X')) {
      return String.fromCodePoint(parseInt(ent.slice(2), 16));
    }
    if (ent.startsWith('#')) {
      return String.fromCodePoint(parseInt(ent.slice(1), 10));
    }
    return m;
  });
}

function escapeText(str) {
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function escapeAttr(str) {
  return escapeText(str).replace(/"/g, '&quot;');
}

function makeErrorDocument(message) {
  const errEl = {
    nodeType: 1,
    nodeName: 'parsererror',
    attributes: [],
    childNodes: [{ nodeType: 3, nodeValue: message }]
  };
  return {
    nodeType: 9,
    documentElement: errEl,
    childNodes: [errEl],
    getElementsByTagName(name) {
      return name === 'parsererror' ? [errEl] : [];
    }
  };
}

function parseAttributes(attrStr) {
  const attrs = [];
  let i = 0;
  const len = attrStr.length;

  while (i < len) {
    while (i < len && /\s/.test(attrStr[i])) i++;
    if (i >= len) break;

    const nameStart = i;
    while (i < len && /[A-Za-z0-9_.:-]/.test(attrStr[i])) i++;
    const name = attrStr.slice(nameStart, i);
    if (!name) return null;

    while (i < len && /\s/.test(attrStr[i])) i++;
    if (attrStr[i] !== '=') return null;
    i++;
    while (i < len && /\s/.test(attrStr[i])) i++;

    const quote = attrStr[i];
    if (quote !== '"' && quote !== "'") return null;
    i++;
    const valStart = i;
    while (i < len && attrStr[i] !== quote) i++;
    if (i >= len) return null;
    const rawVal = attrStr.slice(valStart, i);
    if (hasInvalidXmlAmpersand(rawVal)) return null;
    i++;

    attrs.push({ name, value: decodeEntities(rawVal) });
  }

  return attrs;
}

export class NodeDOMParser {
  parseFromString(xmlStr) {
    if (typeof xmlStr !== 'string' || !xmlStr.trim()) {
      return makeErrorDocument('Empty XML input.');
    }

    const doc = {
      nodeType: 9,
      childNodes: [],
      documentElement: null,
      getElementsByTagName(tagName) {
        const matches = [];
        function walk(node) {
          if (node.nodeType === 1) {
            if (tagName === '*' || node.nodeName === tagName) matches.push(node);
            for (const c of node.childNodes) walk(c);
          }
        }
        for (const c of this.childNodes) walk(c);
        return matches;
      }
    };

    const stack = [doc];
    let i = 0;
    const len = xmlStr.length;

    while (i < len) {
      const parent = stack[stack.length - 1];

      if (xmlStr[i] === '<') {
        if (xmlStr.startsWith('<!--', i)) {
          const endIdx = xmlStr.indexOf('-->', i + 4);
          if (endIdx === -1) return makeErrorDocument('Unterminated XML comment.');
          const commentVal = xmlStr.slice(i + 4, endIdx);
          if (commentVal.includes('--')) return makeErrorDocument('Invalid -- inside XML comment.');
          parent.childNodes.push({ nodeType: 8, nodeName: '#comment', nodeValue: commentVal });
          i = endIdx + 3;
          continue;
        }

        if (xmlStr.startsWith('<![CDATA[', i)) {
          if (parent === doc) return makeErrorDocument('CDATA outside root element.');
          const endIdx = xmlStr.indexOf(']]>', i + 9);
          if (endIdx === -1) return makeErrorDocument('Unterminated CDATA section.');
          parent.childNodes.push({
            nodeType: 4,
            nodeName: '#cdata-section',
            nodeValue: xmlStr.slice(i + 9, endIdx)
          });
          i = endIdx + 3;
          continue;
        }

        if (xmlStr.startsWith('<?', i)) {
          const endIdx = xmlStr.indexOf('?>', i + 2);
          if (endIdx === -1) return makeErrorDocument('Unterminated processing instruction.');
          const piContent = xmlStr.slice(i + 2, endIdx);
          parent.childNodes.push({ nodeType: 7, nodeName: '#pi', nodeValue: piContent });
          i = endIdx + 2;
          continue;
        }

        if (xmlStr.startsWith('</', i)) {
          const endIdx = xmlStr.indexOf('>', i + 2);
          if (endIdx === -1) return makeErrorDocument('Unterminated closing tag.');
          const closeName = xmlStr.slice(i + 2, endIdx).trim();
          if (stack.length <= 1 || parent.nodeName !== closeName) {
            return makeErrorDocument(`Mismatched closing tag </${closeName}>.`);
          }
          stack.pop();
          i = endIdx + 1;
          continue;
        }

        // Opening or self-closing element tag
        let j = i + 1;
        let inQuote = '';
        while (j < len) {
          const ch = xmlStr[j];
          if (inQuote) {
            if (ch === inQuote) inQuote = '';
          } else if (ch === '"' || ch === "'") {
            inQuote = ch;
          } else if (ch === '>') {
            break;
          }
          j++;
        }
        if (j >= len) return makeErrorDocument('Unterminated opening tag.');

        let tagInner = xmlStr.slice(i + 1, j);
        let selfClosing = false;
        if (tagInner.endsWith('/')) {
          selfClosing = true;
          tagInner = tagInner.slice(0, -1);
        }

        const tagMatch = tagInner.match(/^([A-Za-z_][\w:.-]*)([\s\S]*)$/);
        if (!tagMatch) return makeErrorDocument(`Invalid tag syntax: <${tagInner}>`);

        const [, tagName, rawAttrs] = tagMatch;
        const attrs = parseAttributes(rawAttrs);
        if (attrs === null) return makeErrorDocument(`Malformed attributes on <${tagName}>.`);

        const el = {
          nodeType: 1,
          nodeName: tagName,
          attributes: attrs,
          childNodes: [],
          selfClosing
        };

        if (parent === doc) {
          if (doc.documentElement) return makeErrorDocument('Multiple root elements.');
          doc.documentElement = el;
        }
        parent.childNodes.push(el);

        if (!selfClosing) {
          stack.push(el);
        }
        i = j + 1;
      } else {
        let nextLt = xmlStr.indexOf('<', i);
        if (nextLt === -1) nextLt = len;
        const rawText = xmlStr.slice(i, nextLt);
        if (parent === doc) {
          if (rawText.trim()) return makeErrorDocument('Text content outside root element.');
          parent.childNodes.push({ nodeType: 3, nodeName: '#text', nodeValue: rawText });
        } else {
          if (hasInvalidXmlAmpersand(rawText)) {
            return makeErrorDocument('Unescaped & in XML text node.');
          }
          parent.childNodes.push({ nodeType: 3, nodeName: '#text', nodeValue: decodeEntities(rawText) });
        }
        i = nextLt;
      }
    }

    if (stack.length !== 1) {
      return makeErrorDocument(`Unclosed element <${stack[stack.length - 1].nodeName}>.`);
    }
    if (!doc.documentElement) {
      return makeErrorDocument('Missing root element.');
    }

    return doc;
  }
}

export class NodeXMLSerializer {
  serializeToString(node) {
    if (!node) return '';
    if (node.nodeType === 9) {
      return node.childNodes.map((c) => this.serializeToString(c)).join('');
    }
    if (node.nodeType === 3) {
      return escapeText(node.nodeValue || '');
    }
    if (node.nodeType === 4) {
      return `<![CDATA[${node.nodeValue || ''}]]>`;
    }
    if (node.nodeType === 8) {
      return `<!--${node.nodeValue || ''}-->`;
    }
    if (node.nodeType === 7) {
      return `<?${node.nodeValue || ''}?>`;
    }
    if (node.nodeType === 1) {
      const attrPart = node.attributes && node.attributes.length
        ? ' ' + node.attributes.map((a) => `${a.name}="${escapeAttr(a.value)}"`).join(' ')
        : '';
      if (node.selfClosing && (!node.childNodes || node.childNodes.length === 0)) {
        return `<${node.nodeName}${attrPart}/>`;
      }
      const children = (node.childNodes || []).map((c) => this.serializeToString(c)).join('');
      return `<${node.nodeName}${attrPart}>${children}</${node.nodeName}>`;
    }
    return '';
  }
}

export const nodeXmlImpl = {
  DOMParser: NodeDOMParser,
  XMLSerializer: NodeXMLSerializer
};
