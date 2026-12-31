// A small JavaScript lexer and function scanner.
//
// The variant and data-flow passes need three things the regex-and-braces scanner
// used in 1.1 could not give: reliable function boundaries (braces inside strings,
// template literals, regex literals and comments were counted as code), parameter
// lists, and token-level context for spotting guards and sinks.
//
// This is not a parser. It produces a token stream with line numbers, then finds
// function bodies by matching braces on tokens, which is exact because strings,
// comments and regex literals never reach the brace counter as punctuation.

const REGEX_PRECEDERS = new Set([
  "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";", "+", "-", "*", "%", "<", ">",
  "~", "^", "=>", "return", "typeof", "instanceof", "in", "of", "new", "delete", "void",
  "case", "do", "else", "yield", "await",
]);

const MODIFIERS = new Set(["static", "async", "get", "set", "public", "private", "protected"]);

// Words that can be followed by "(" without being a function definition.
const NOT_A_NAME = new Set([
  "if", "for", "while", "switch", "catch", "function", "return", "typeof", "new",
  "delete", "void", "in", "of", "do", "else", "case", "throw", "await", "yield",
  "instanceof", "with", "try", "finally", "class", "extends", "super", "import",
]);

export function tokenize(src) {
  const toks = [];
  let i = 0;
  let line = 1;
  const n = src.length;
  const push = (t, v, l) => toks.push({ t, v, line: l });
  const lastSignificant = () => toks[toks.length - 1];

  while (i < n) {
    const c = src[i];
    if (c === "\n") { line++; i++; continue; }
    if (c === " " || c === "\t" || c === "\r" || c === "\f" || c === "\v") { i++; continue; }

    // comments
    if (c === "/" && src[i + 1] === "/") {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && src[i + 1] === "*") {
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) { if (src[i] === "\n") line++; i++; }
      i += 2;
      continue;
    }

    // strings
    if (c === '"' || c === "'") {
      const startLine = line;
      let j = i + 1;
      let out = "";
      while (j < n) {
        const d = src[j];
        if (d === "\\") { out += src[j + 1] || ""; j += 2; continue; }
        if (d === c) { j++; break; }
        if (d === "\n") { line++; }
        out += d;
        j++;
      }
      push("s", out, startLine);
      i = j;
      continue;
    }

    // template literals: the text is a string, but ${...} is code and is kept as
    // tokens so that a sink inside an interpolation is still visible.
    if (c === "`") {
      const startLine = line;
      let j = i + 1;
      let out = "";
      while (j < n) {
        const d = src[j];
        if (d === "\\") { out += src[j + 1] || ""; j += 2; continue; }
        if (d === "`") { j++; break; }
        if (d === "$" && src[j + 1] === "{") {
          push("s", out, startLine);
          out = "";
          let depth = 1;
          j += 2;
          const exprStart = j;
          while (j < n && depth > 0) {
            if (src[j] === "{") depth++;
            else if (src[j] === "}") depth--;
            else if (src[j] === "\n") line++;
            j++;
          }
          const expr = src.slice(exprStart, j - 1);
          for (const t of tokenize(expr)) push(t.t, t.v, line);
          push("s", "", line);
          continue;
        }
        if (d === "\n") line++;
        out += d;
        j++;
      }
      push("s", out, startLine);
      i = j;
      continue;
    }

    // regex literal or division
    if (c === "/") {
      const prev = lastSignificant();
      const isRegex = !prev || (prev.t === "p" && REGEX_PRECEDERS.has(prev.v)) || (prev.t === "w" && REGEX_PRECEDERS.has(prev.v));
      if (isRegex) {
        const startLine = line;
        let j = i + 1;
        let inClass = false;
        let ok = false;
        while (j < n) {
          const d = src[j];
          if (d === "\\") { j += 2; continue; }
          if (d === "\n") break;
          if (d === "[") inClass = true;
          else if (d === "]") inClass = false;
          else if (d === "/" && !inClass) { ok = true; j++; break; }
          j++;
        }
        if (ok) {
          while (j < n && /[a-z]/i.test(src[j])) j++;
          push("r", src.slice(i, j), startLine);
          i = j;
          continue;
        }
      }
    }

    if (/[0-9]/.test(c) || (c === "." && /[0-9]/.test(src[i + 1] || ""))) {
      let j = i;
      while (j < n && /[0-9a-fA-FxXoObBeE._]/.test(src[j])) j++;
      push("n", src.slice(i, j), line);
      i = j;
      continue;
    }

    if (/[A-Za-z_$\u0080-\uffff]/.test(c)) {
      let j = i;
      while (j < n && /[A-Za-z0-9_$\u0080-\uffff]/.test(src[j])) j++;
      push("w", src.slice(i, j), line);
      i = j;
      continue;
    }

    // multi-character operators worth keeping whole
    const three = src.slice(i, i + 3);
    const two = src.slice(i, i + 2);
    if (["===", "!==", ">>>", "**="].includes(three)) { push("p", three, line); i += 3; continue; }
    if (["==", "!=", "<=", ">=", "=>", "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "**", "??", "?.", "<<", ">>", "|=", "&=", "^="].includes(two)) {
      push("p", two, line); i += 2; continue;
    }
    push("p", c, line);
    i++;
  }
  return toks;
}

const OPENERS = new Set(["(", "[", "{"]);
const CLOSERS = new Set([")", "]", "}"]);

function matchParen(toks, start) {
  let depth = 0;
  for (let i = start; i < toks.length; i++) {
    const v = toks[i].v;
    if (toks[i].t !== "p") continue;
    if (OPENERS.has(v)) depth++;
    else if (CLOSERS.has(v)) { depth--; if (depth === 0) return i; }
  }
  return -1;
}

function paramsOf(toks, openIdx, closeIdx) {
  const out = [];
  let cur = [];
  for (let i = openIdx + 1; i < closeIdx; i++) {
    const t = toks[i];
    if (t.t === "p" && t.v === ",") {
      if (cur.length) out.push(cur[0]);
      cur = [];
      continue;
    }
    if (t.t === "p" && (t.v === "=" || t.v === "..." || t.v === "{" || t.v === "[")) {
      if (cur.length) { out.push(cur[0]); cur = []; }
      continue;
    }
    if (t.t === "w" && !cur.length) cur.push(t.v);
  }
  if (cur.length) out.push(cur[0]);
  return out.filter(Boolean);
}

// Line numbers for a token range, so statements can be attributed to lines.
function lineIndex(toks) {
  const byLine = new Map();
  for (const t of toks) {
    if (!byLine.has(t.line)) byLine.set(t.line, []);
    byLine.get(t.line).push(t);
  }
  return byLine;
}

export function functions(src) {
  const toks = tokenize(src);
  const found = [];
  const starts = [];

  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (t.t !== "w") continue;

    // function [name] ( params ) { body }
    if (t.v === "function") {
      let j = i + 1;
      if (toks[j] && toks[j].t === "p" && toks[j].v === "*") j++;
      let name = null;
      if (toks[j] && toks[j].t === "w") { name = toks[j].v; j++; }
      if (!toks[j] || toks[j].v !== "(") continue;
      const close = matchParen(toks, j);
      if (close < 0) continue;
      const params = paramsOf(toks, j, close);
      let k = close + 1;
      if (toks[k] && toks[k].v === "{") {
        const end = matchParen(toks, k);
        if (end > k) starts.push({ name: name || inferName(toks, i), kind: "function", open: k, close: end, line: t.line, params });
      }
      continue;
    }

    // name ( params ) { ... }   (class methods and object methods)
    if (!NOT_A_NAME.has(t.v) && toks[i + 1] && toks[i + 1].t === "p" && toks[i + 1].v === "(") {
      const prev = toks[i - 1];
      const atStatementStart =
        !prev ||
        (prev.t === "p" && ["{", "}", ";", "*"].includes(prev.v)) ||
        (prev.t === "w" && MODIFIERS.has(prev.v));
      if (!atStatementStart) continue;
      const close = matchParen(toks, i + 1);
      if (close < 0) continue;
      const after = toks[close + 1];
      if (!after || after.v !== "{") continue;
      const end = matchParen(toks, close + 1);
      if (end <= close) continue;
      starts.push({ name: t.v, kind: "method", open: close + 1, close: end, line: t.line, params: paramsOf(toks, i + 1, close) });
      continue;
    }

    // name = function ... handled above; name = ( ... ) => { ... } and name = x => { ... }
    // also the object-literal form `name: ( ... ) => { ... }`
    if (toks[i + 1] && toks[i + 1].t === "p" && (toks[i + 1].v === "=" || toks[i + 1].v === ":")) {
      let j = i + 2;
      if (toks[j] && toks[j].t === "w" && toks[j].v === "async") j++;
      let params = [];
      let bodyStart = -1;
      if (toks[j] && toks[j].v === "(") {
        const close = matchParen(toks, j);
        if (close < 0) continue;
        params = paramsOf(toks, j, close);
        if (toks[close + 1] && toks[close + 1].v === "=>") bodyStart = close + 2;
      } else if (toks[j] && toks[j].t === "w" && toks[j + 1] && toks[j + 1].v === "=>") {
        params = [toks[j].v];
        bodyStart = j + 2;
      }
      if (bodyStart > 0 && toks[bodyStart] && toks[bodyStart].v === "{") {
        const end = matchParen(toks, bodyStart);
        if (end > bodyStart) starts.push({ name: t.v, kind: "arrow", open: bodyStart, close: end, line: t.line, params });
      }
    }
  }

  // De-duplicate identical bodies (a method also matches the function form) and
  // convert token offsets to line ranges plus body text.
  const seen = new Set();
  const out = [];
  const lineStarts = [0];
  for (let i = 0; i < src.length; i++) if (src[i] === "\n") lineStarts.push(i + 1);
  const offsetOfLine = (l) => lineStarts[Math.min(l - 1, lineStarts.length - 1)];
  for (const s of starts) {
    const key = `${s.open}:${s.close}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const startLine = toks[s.open].line;
    const endLine = toks[s.close].line;
    const bodyText = src.slice(offsetOfLine(startLine), Math.min(src.length, offsetOfLine(endLine + 1)));
    out.push({
      name: s.name || "<anonymous>",
      kind: s.kind,
      line: startLine,
      end: endLine,
      params: s.params,
      body: bodyText,
      lines: bodyText.split("\n").map((text, k) => ({ n: startLine + k, text })),
    });
  }
  out.sort((a, b) => a.line - b.line || b.end - a.end);
  return out;
}

function inferName(toks, i) {
  for (let k = i - 1; k >= 0 && k > i - 4; k--) {
    const t = toks[k];
    if (t.t === "w") return t.v;
    if (t.t === "p" && t.v !== "=" && t.v !== ":" && t.v !== "(") break;
  }
  return "<anonymous>";
}

export { lineIndex };
