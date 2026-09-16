/**
 * Custom Semgrep rules (OWASP Top 10 mapped to OmniVigil detector IDs).
 * Written to a temp config when the Semgrep adapter runs; never executed as exploits.
 */
export const SEMGREP_CUSTOM_RULES_YAML = `rules:
  - id: omnivigil.xss-dom
    message: Untrusted data reaches an HTML sink (CWE-79 / A03).
    languages: [javascript, typescript]
    severity: ERROR
    metadata:
      cwe: "CWE-79"
      owasp: "A03:2021"
      omnivigil_detector: xss-dom
    patterns:
      - pattern-either:
          - pattern: $X.innerHTML = $Y
          - pattern: document.write($Y)
          - pattern: $RES.send($HTML + $REQ.query.$P)
  - id: omnivigil.ssrf-url
    message: Outbound request uses a request-controlled URL (CWE-918 / A10).
    languages: [javascript, typescript, python]
    severity: ERROR
    metadata:
      cwe: "CWE-918"
      owasp: "A10:2021"
      omnivigil_detector: ssrf-url
    patterns:
      - pattern-either:
          - pattern: fetch($REQ.query.$P)
          - pattern: requests.get($URL)
          - pattern: axios.get($REQ.query.$P)
  - id: omnivigil.sql-concat
    message: SQL built by concatenation or interpolation (CWE-89 / A03).
    languages: [javascript, typescript, python, go, java]
    severity: ERROR
    metadata:
      cwe: "CWE-89"
      owasp: "A03:2021"
      omnivigil_detector: sql-concat
    patterns:
      - pattern-either:
          - pattern: $DB.query(\`...$X...\`)
          - pattern: $CUR.execute($SQL + $X)
  - id: omnivigil.command-injection
    message: OS command influenced by request data (CWE-78 / A03).
    languages: [javascript, typescript, python, go, java]
    severity: ERROR
    metadata:
      cwe: "CWE-78"
      owasp: "A03:2021"
      omnivigil_detector: command-injection
    patterns:
      - pattern-either:
          - pattern: exec($CMD + $REQ.query.$P)
          - pattern: os.system($X)
          - pattern: Runtime.getRuntime().exec($X)
  - id: omnivigil.jwt-misconfiguration
    message: JWT decoded without verify or alg=none accepted (CWE-347 / A02).
    languages: [javascript, typescript]
    severity: ERROR
    metadata:
      cwe: "CWE-347"
      owasp: "A02:2021"
      omnivigil_detector: jwt-misconfiguration
    patterns:
      - pattern-either:
          - pattern: jwt.decode($T)
          - pattern: jwt.verify($T, $S, { algorithms: ["none"] })
  - id: omnivigil.open-redirect
    message: Redirect target taken from user input (CWE-601 / A01).
    languages: [javascript, typescript, python]
    severity: WARNING
    metadata:
      cwe: "CWE-601"
      owasp: "A01:2021"
      omnivigil_detector: open-redirect
    patterns:
      - pattern-either:
          - pattern: $RES.redirect($REQ.query.$P)
          - pattern: redirect(request.args[$K])
  - id: omnivigil.insecure-deserialization
    message: Insecure deserializer (CWE-502 / A08).
    languages: [python, java]
    severity: ERROR
    metadata:
      cwe: "CWE-502"
      owasp: "A08:2021"
      omnivigil_detector: insecure-deserialization
    patterns:
      - pattern-either:
          - pattern: pickle.loads($X)
          - pattern: yaml.load($X)
          - pattern: new ObjectInputStream($X)
  - id: omnivigil.secrets-hardcoded
    message: Hard-coded credential (CWE-798 / A07).
    languages: [javascript, typescript, python, go, java]
    severity: WARNING
    metadata:
      cwe: "CWE-798"
      owasp: "A07:2021"
      omnivigil_detector: secrets-hardcoded
    patterns:
      - pattern-regex: '(AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----)'
  - id: omnivigil.csrf-missing
    message: CSRF protection disabled (CWE-352 / A01).
    languages: [python, javascript, typescript]
    severity: WARNING
    metadata:
      cwe: "CWE-352"
      owasp: "A01:2021"
      omnivigil_detector: csrf-missing
    patterns:
      - pattern-either:
          - pattern: csrf_exempt
          - pattern: "{ csrf: false }"
`;

export const SEMGREP_OWASP_CONFIG = "p/owasp-top-ten";

export const SEMGREP_CHECK_TO_DETECTOR: Record<string, string> = {
  "javascript.express.security.audit.xss": "xss-dom",
  "javascript.lang.security.audit.sqli": "sql-concat",
  "python.lang.security.audit.exec": "eval-code-injection",
  "generic.secrets": "secrets-hardcoded",
  "omnivigil.xss-dom": "xss-dom",
  "omnivigil.ssrf-url": "ssrf-url",
  "omnivigil.sql-concat": "sql-concat",
  "omnivigil.command-injection": "command-injection",
  "omnivigil.jwt-misconfiguration": "jwt-misconfiguration",
  "omnivigil.open-redirect": "open-redirect",
  "omnivigil.insecure-deserialization": "insecure-deserialization",
  "omnivigil.secrets-hardcoded": "secrets-hardcoded",
  "omnivigil.csrf-missing": "csrf-missing",
};
