const CWE_CLASS = {
  "CWE-1321": "prototype-pollution",
  "CWE-770": "resource-exhaustion",
  "CWE-1333": "redos",
  "CWE-94": "code-injection",
  "CWE-95": "code-injection",
  "CWE-77": "command-injection",
  "CWE-78": "command-injection",
  "CWE-22": "path-traversal",
  "CWE-23": "path-traversal",
  "CWE-79": "xss",
  "CWE-80": "xss",
  "CWE-200": "credential-leak",
  "CWE-201": "credential-leak",
  "CWE-522": "credential-leak",
  "CWE-327": "crypto-confusion",
  "CWE-347": "crypto-confusion",
  "CWE-400": "resource-exhaustion",
  "CWE-20": "input-validation",
  "CWE-203": "side-channel",
  "CWE-208": "side-channel",
  "CWE-502": "deserialization",
  "CWE-611": "xxe",
  "CWE-918": "ssrf",
  "CWE-601": "open-redirect",
};

const STYLES = [
  ["length-limit", /\b(maxlen|max_len|maxLength|MAX_|limit|len\(|\.length\b|size)\b[^\n]*[<>]=?|if\s+len\(/i],
  ["allowlist", /allow|whitelist|permit|isConstructorOrProto|valid_?name|ALLOWED|in\s+\(|__proto__|constructor/i],
  ["escaping", /escape|markupsafe|html\.escape|xmlattr|quote\(|sanitiz/i],
  ["scheme-check", /startswith\(|scheme|isSecure|https?:/i],
  ["regex-tightened", /re\.compile|new RegExp|RegExp\(|\\s\{0,\d+\}/],
  ["buffer-boundary", /boundary|buffer|partial|data_end/i],
  ["key-validation", /\bkey\b[^\n]*(space|\\s|strip|empty)/i],
  ["type-check", /isinstance|typeof|instanceof|is_?str|is_?bytes/i],
  ["dependency-pin", /version|require|dependency|pin/i],
];

export function classify({ cwes = [], diff, description = "" }) {
  const vulnClass = pickClass(cwes, description);
  const added = diff.files.filter((f) => !/tests?\//.test(f.path)).flatMap((f) => f.added.map((l) => l.text));
  const removed = diff.files.filter((f) => !/tests?\//.test(f.path)).flatMap((f) => f.removed.map((l) => l.text));
  const addedText = added.join("\n");
  const signals = [];
  for (const [name, re] of STYLES) {
    if (re.test(addedText)) signals.push(name);
  }
  let fixStyle = signals.length ? signals.slice(0, 3).join("+") : "unclassified";
  if (!added.length && !removed.length) fixStyle = "no-source-change";
  else if (!added.length && removed.length) fixStyle = "code-removal";
  return {
    vulnClass,
    fixStyle,
    signals,
    evidence: {
      added_lines: added.length,
      removed_lines: removed.length,
      sample_added: added.slice(0, 6),
      sample_removed: removed.slice(0, 6),
    },
  };
}

function pickClass(cwes, description) {
  for (const cwe of cwes) if (CWE_CLASS[cwe]) return CWE_CLASS[cwe];
  const d = description.toLowerCase();
  if (/prototype pollution/.test(d)) return "prototype-pollution";
  if (/regular expression denial of service|redos|catastrophic backtracking/.test(d)) return "redos";
  if (/command injection|code injection/.test(d)) return "code-injection";
  if (/path traversal|directory traversal/.test(d)) return "path-traversal";
  if (/cross-site scripting|\bxss\b/.test(d)) return "xss";
  if (/credential|proxy-authorization|leak/.test(d)) return "credential-leak";
  return "unknown";
}
